# Web Admin Type Contracts

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `storage.d.ts` | UI | Defines validated decimal-string storage views, classified readonly panel phases and context/API/clock effect ports. | Type-only; display state is server-reported and cannot authorize execution or infer Agent connectivity. |
| `api.d.ts` | Interface | Defines request inputs and minimal HTTP/query/cancellation ports. | Type-only; response bodies stay unknown until validated. |
| `accounts.d.ts` | UI | Defines safe account snapshots and account-effect/callback ports. | Type-only; once-only credentials remain outside snapshots. |
| `catalog.d.ts` | UI | Defines catalog metadata/pages, explicit mutations, safe review/preview/intent views and effect ownership. | Type-only; catalog state never authorizes execution or repeats uncertain submissions. |
| `ui-clock.d.ts` | UI | Defines the timer port shared by effect owners in browser and Node test contexts. | Type-only; timer handles belong to their creating clock. |
| `admin-view.d.ts` | UI | Defines the minimal inventory, telemetry, Job/result, artifact and operational view/control shapes. | Type-only; untrusted HTTP values require validation before entering these read models. |
| `admin-dom.d.ts` | UI | Defines element effects and optional Catalog/observation panel composition inputs. | Type-only minimal DOM ports; real HTML kinds and unknown delegated targets are validated by the composing view. |
