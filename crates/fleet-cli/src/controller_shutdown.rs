//! Owns the CLI Controller's planned-stop flag registrations for its entire run.
//! No signal thread or mutable configuration is introduced. Store/session/worker
//! shutdown remains owned by the Controller's existing stop callback boundary.

use fleet_controller::{ControllerError, ControllerServerConfig};
#[cfg(unix)]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
struct StopOwner {
    flag: Arc<AtomicBool>,
    registrations: Vec<signal_hook::SigId>,
}

#[cfg(unix)]
impl StopOwner {
    fn register() -> std::io::Result<Self> {
        let mut owner = Self {
            flag: Arc::new(AtomicBool::new(false)),
            registrations: Vec::new(),
        };
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            owner.registrations.push(signal_hook::flag::register(
                signal,
                Arc::clone(&owner.flag),
            )?);
        }
        Ok(owner)
    }
}

#[cfg(unix)]
impl Drop for StopOwner {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

pub(crate) fn run(config: ControllerServerConfig) -> Result<(), ControllerError> {
    #[cfg(unix)]
    {
        let owner = StopOwner::register().map_err(ControllerError::Io)?;
        let flag = Arc::clone(&owner.flag);
        let result = fleet_controller::start_controller_server_until(config, move || {
            flag.load(Ordering::SeqCst)
        });
        drop(owner);
        result
    }
    #[cfg(not(unix))]
    fleet_controller::start_controller_server(config)
}
