//! Agent-only preparation-scoped OpenBao operation.
//! The bootstrap client/origin/mapping are immutable; each operation owns its token
//! and never retries authentication or places credentials in shared client headers.

use crate::openbao_bootstrap::{OpenBaoBootstrap, OpenBaoSecretLocation};
use fleet_application::{
    ResolvedSecret,
    secret_preparation::{SecretOperationContext, SecretPreparationProvider, SecretRevokeOutcome},
};
use fleet_domain::{
    SecretRef,
    secret_preparation::{
        SECRET_MAX_PATHS, SECRET_MAX_RESPONSE_BYTES, SECRET_MAX_TOKEN_TTL_SECONDS,
        SECRET_MAX_VALUE_BYTES, SECRET_MIN_TOKEN_TTL_SECONDS, SecretMaterialBudget,
        SecretPreparationFailure as Failure,
    },
};
use reqwest::blocking::{Body, Response};
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

// Reserves upstream input/render/value/report headroom; no allocation occurs here.
const EXTERNAL_PREPARATION_RESERVE: usize = 8 * 1024 * 1024;
const JSON_PARSER_CHARGE_FACTOR: usize = 64;

pub struct OpenBaoPreparation {
    bootstrap: Arc<OpenBaoBootstrap>,
    auth_attempted: bool,
    token: Option<Zeroizing<String>>,
    expires_at_ms: Option<u64>,
    snapshots: BTreeMap<(String, String), KvSnapshot>,
    material_budget: SecretMaterialBudget,
}

impl Debug for OpenBaoPreparation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenBaoPreparation")
            .field("auth_attempted", &self.auth_attempted)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl OpenBaoPreparation {
    pub fn new(bootstrap: Arc<OpenBaoBootstrap>) -> Self {
        Self {
            bootstrap,
            auth_attempted: false,
            token: None,
            expires_at_ms: None,
            snapshots: BTreeMap::new(),
            material_budget: SecretMaterialBudget::default(),
        }
    }

    fn token_header(&self) -> Result<HeaderValue, Failure> {
        let token = self.token.as_ref().ok_or(Failure::Authentication)?;
        let mut header = HeaderValue::from_str(token).map_err(|_| Failure::Authentication)?;
        header.set_sensitive(true);
        Ok(header)
    }

    fn load_path(
        &mut self,
        location: &OpenBaoSecretLocation,
        context: &SecretOperationContext<'_>,
    ) -> Result<(), Failure> {
        if self.snapshots.len() >= SECRET_MAX_PATHS {
            return Err(Failure::ResourceLimit);
        }
        if self.material_budget.used_bytes() == 0 {
            self.material_budget.reserve(EXTERNAL_PREPARATION_RESERVE)?;
        }
        let response = self
            .bootstrap
            .http_client()
            .get(format!(
                "{}/v1/{}/data/{}",
                self.bootstrap.settings().origin(),
                location.mount(),
                location.path()
            ))
            .timeout(Duration::from_millis(context.remaining_request_ms()?))
            .header("X-Vault-Token", self.token_header()?)
            .send()
            .map_err(|_| Failure::Transport)?;
        match response.status().as_u16() {
            200 => {}
            401 => return Err(Failure::Authentication),
            403 => return Err(Failure::Denied),
            404 => return Err(Failure::NotFound),
            _ => return Err(Failure::Transport),
        }
        let body = bounded_response(response, || context.remaining_request_ms())?;
        let parser_charge = body
            .len()
            .checked_mul(JSON_PARSER_CHARGE_FACTOR)
            .and_then(|bytes| bytes.checked_add(body.capacity()))
            .and_then(|bytes| bytes.checked_add(8192))
            .ok_or(Failure::ResourceLimit)?;
        self.material_budget.reserve(parser_charge)?;
        let decoded = self.decode_snapshot(&body, location);
        drop(body);
        self.material_budget.release(parser_charge)?;
        let snapshot = decoded?;
        context.remaining_request_ms()?;
        self.material_budget.reserve(snapshot.accounted_bytes)?;
        self.snapshots.insert(
            (location.mount().to_owned(), location.path().to_owned()),
            snapshot,
        );
        Ok(())
    }

    fn decode_snapshot(
        &self,
        body: &[u8],
        location: &OpenBaoSecretLocation,
    ) -> Result<KvSnapshot, Failure> {
        let mut wire: KvResponse =
            serde_json::from_slice(body).map_err(|_| Failure::InvalidValue)?;
        if wire.data.metadata.destroyed || !wire.data.metadata.deletion_time.is_empty() {
            return Err(Failure::NotFound);
        }
        if wire.data.metadata.version == 0 {
            return Err(Failure::InvalidValue);
        }
        let mut source = wire.data.data.take().ok_or(Failure::NotFound)?;
        let mut fields = BTreeMap::new();
        let mut accounted_bytes = location
            .mount()
            .len()
            .checked_add(location.path().len())
            .ok_or(Failure::ResourceLimit)?;
        // Retain only bootstrap-mapped fields for this path. Other KV values are wiped.
        for mapped in
            self.bootstrap.bindings().values().filter(|mapped| {
                mapped.mount() == location.mount() && mapped.path() == location.path()
            })
        {
            if fields.contains_key(mapped.field()) {
                continue;
            }
            let field = match source.0.remove(mapped.field()) {
                Some(serde_json::Value::String(value)) => {
                    let value = Zeroizing::new(value);
                    if value.len() > SECRET_MAX_VALUE_BYTES {
                        Err(Failure::ResourceLimit)
                    } else {
                        accounted_bytes = accounted_bytes
                            .checked_add(value.capacity())
                            .ok_or(Failure::ResourceLimit)?;
                        Ok(CachedSecret(value))
                    }
                }
                Some(mut value) => {
                    wipe_json(&mut value);
                    Err(Failure::InvalidValue)
                }
                None => Err(Failure::NotFound),
            };
            accounted_bytes = accounted_bytes
                .checked_add(mapped.field().len())
                .and_then(|bytes| bytes.checked_add(512))
                .ok_or(Failure::ResourceLimit)?;
            fields.insert(mapped.field().to_owned(), field);
        }
        Ok(KvSnapshot {
            version: wire.data.metadata.version,
            fields,
            accounted_bytes,
        })
    }
}

struct CachedSecret(Zeroizing<String>);
impl Debug for CachedSecret {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CachedSecret([REDACTED])")
    }
}

struct KvSnapshot {
    version: u64,
    fields: BTreeMap<String, Result<CachedSecret, Failure>>,
    accounted_bytes: usize,
}
impl Debug for KvSnapshot {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KvSnapshot")
            .field("version", &self.version)
            .field("fields", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
struct KvResponse {
    data: KvData,
}
#[derive(Deserialize)]
struct KvData {
    data: Option<SensitiveFields>,
    metadata: KvMetadata,
}
#[derive(Deserialize)]
struct KvMetadata {
    version: u64,
    destroyed: bool,
    deletion_time: Zeroizing<String>,
}

struct SensitiveFields(BTreeMap<String, serde_json::Value>);
impl<'de> Deserialize<'de> for SensitiveFields {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldsVisitor;
        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = SensitiveFields;
            fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("unique KV fields")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = SensitiveFields(BTreeMap::new());
                while let Some(mut key) = map.next_key::<String>()? {
                    let mut value = map.next_value::<serde_json::Value>()?;
                    if fields.0.contains_key(&key) {
                        key.zeroize();
                        wipe_json(&mut value);
                        return Err(serde::de::Error::custom("duplicate KV field"));
                    }
                    fields.0.insert(key, value);
                }
                Ok(fields)
            }
        }
        deserializer.deserialize_map(FieldsVisitor)
    }
}
impl Drop for SensitiveFields {
    fn drop(&mut self) {
        for (mut key, mut value) in std::mem::take(&mut self.0) {
            key.zeroize();
            wipe_json(&mut value);
        }
    }
}
fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(values) => {
            for value in values {
                wipe_json(value);
            }
        }
        serde_json::Value::Object(values) => {
            for (mut key, mut value) in std::mem::take(values) {
                key.zeroize();
                wipe_json(&mut value);
            }
        }
        _ => {}
    }
    *value = serde_json::Value::Null;
}

#[derive(Serialize)]
struct AppRoleLogin<'a> {
    role_id: &'a str,
    secret_id: &'a str,
}

#[derive(Deserialize)]
struct AuthenticationResponse {
    auth: AuthenticationToken,
}

#[derive(Deserialize)]
struct AuthenticationToken {
    client_token: Zeroizing<String>,
    lease_duration: Option<u64>,
    token_type: Option<String>,
}

fn bounded_response(
    mut response: Response,
    check_budget: impl Fn() -> Result<u64, Failure>,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if response
        .content_length()
        .is_some_and(|bytes| bytes > SECRET_MAX_RESPONSE_BYTES as u64)
    {
        return Err(Failure::ResourceLimit);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(SECRET_MAX_RESPONSE_BYTES + 1));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        check_budget()?;
        let available = (SECRET_MAX_RESPONSE_BYTES + 1 - body.len()).min(chunk.len());
        let read = response
            .read(&mut chunk[..available])
            .map_err(|_| Failure::Transport)?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
        if body.len() > SECRET_MAX_RESPONSE_BYTES {
            return Err(Failure::ResourceLimit);
        }
    }
    check_budget()?;
    Ok(body)
}

impl SecretPreparationProvider for OpenBaoPreparation {
    fn validate_references(&self, references: &[SecretRef]) -> Result<(), Failure> {
        if references
            .iter()
            .any(|r| !self.bootstrap.bindings().contains_key(r))
        {
            return Err(Failure::Denied);
        }
        let paths = references
            .iter()
            .filter_map(|r| self.bootstrap.bindings().get(r))
            .map(|location| (location.mount(), location.path()))
            .collect::<BTreeSet<_>>();
        if paths.len() > SECRET_MAX_PATHS {
            return Err(Failure::ResourceLimit);
        }
        Ok(())
    }

    fn authenticate(&mut self, context: &SecretOperationContext<'_>) -> Result<(), Failure> {
        if self.auth_attempted || context.is_cleanup() {
            return Err(Failure::Authentication);
        }
        self.auth_attempted = true;
        let timeout = Duration::from_millis(context.remaining_request_ms()?);
        let request = AppRoleLogin {
            role_id: &self.bootstrap.credentials.role_id,
            secret_id: &self.bootstrap.credentials.secret_id,
        };
        let body =
            Zeroizing::new(serde_json::to_vec(&request).map_err(|_| Failure::Authentication)?);
        let length = body.len() as u64;
        let response = self
            .bootstrap
            .http_client()
            .post(format!(
                "{}/v1/auth/{}/login",
                self.bootstrap.settings().origin(),
                self.bootstrap.settings().auth_mount()
            ))
            .header(CONTENT_TYPE, "application/json")
            .timeout(timeout)
            .body(Body::sized(Cursor::new(body), length))
            .send()
            .map_err(|_| Failure::Transport)?;
        if response.status().as_u16() != 200 {
            return Err(
                if response.status().is_client_error() && response.status().as_u16() != 429 {
                    Failure::Authentication
                } else {
                    Failure::Transport
                },
            );
        }
        let body = bounded_response(response, || context.remaining_issued_token_response_ms())?;
        let auth: AuthenticationResponse =
            serde_json::from_slice(&body).map_err(|_| Failure::Authentication)?;
        if auth.auth.client_token.is_empty()
            || auth.auth.client_token.len() > 8192
            || !auth.auth.client_token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Failure::Authentication);
        }
        // Retain a usable token before checking metadata so rejected TTL/type can still be revoked.
        self.token = Some(auth.auth.client_token);
        let ttl = auth.auth.lease_duration.ok_or(Failure::Authentication)?;
        if auth.auth.token_type.as_deref() != Some("service")
            || !(SECRET_MIN_TOKEN_TTL_SECONDS..=SECRET_MAX_TOKEN_TTL_SECONDS).contains(&ttl)
        {
            return Err(Failure::Authentication);
        }
        self.expires_at_ms = Some(
            context
                .monotonic_now_ms()?
                .checked_add(ttl.checked_mul(1000).ok_or(Failure::ResourceLimit)?)
                .ok_or(Failure::ResourceLimit)?,
        );
        Ok(())
    }

    fn resolve(
        &mut self,
        reference: &SecretRef,
        context: &SecretOperationContext<'_>,
    ) -> Result<ResolvedSecret, Failure> {
        if context.is_cleanup() {
            return Err(Failure::InvalidTransition);
        }
        let now = context.monotonic_now_ms()?;
        if self.token.is_none() || self.expires_at_ms.is_none_or(|expires| now >= expires) {
            return Err(Failure::Authentication);
        }
        let location = self
            .bootstrap
            .bindings()
            .get(reference)
            .ok_or(Failure::Denied)?
            .clone();
        let key = (location.mount().to_owned(), location.path().to_owned());
        if !self.snapshots.contains_key(&key) {
            self.load_path(&location, context)?;
        }
        let snapshot = self.snapshots.get(&key).ok_or(Failure::NotFound)?;
        match snapshot.fields.get(location.field()) {
            Some(Ok(secret)) => Ok(ResolvedSecret::new(secret.0.as_str())),
            Some(Err(failure)) => Err(*failure),
            None => Err(Failure::NotFound),
        }
    }

    fn revoke(
        &mut self,
        context: &SecretOperationContext<'_>,
    ) -> Result<SecretRevokeOutcome, Failure> {
        self.snapshots.clear();
        self.material_budget = SecretMaterialBudget::default();
        if self.token.is_none() {
            return Ok(SecretRevokeOutcome::NoKnownToken);
        }
        let response = self
            .bootstrap
            .http_client()
            .post(format!(
                "{}/v1/auth/token/revoke-self",
                self.bootstrap.settings().origin()
            ))
            .timeout(Duration::from_millis(context.remaining_request_ms()?))
            .header("X-Vault-Token", self.token_header()?)
            .send()
            .map_err(|_| Failure::RevokeUnconfirmed)?;
        if response.status().as_u16() != 204 {
            return Err(Failure::RevokeUnconfirmed);
        }
        self.token.take();
        self.expires_at_ms = None;
        Ok(SecretRevokeOutcome::Confirmed)
    }
}

#[cfg(all(test, unix))]
#[path = "openbao_tests.rs"]
mod tests;
