# Workflow Source Index

| Path | Kind | Responsibility | Boundary / Side effects |
| --- | --- | --- | --- |
| `admin-quality.yml` | Tooling | Checks locked Admin compiler/API contracts, behavior and static assets for PRs and reusable release calls. | Read-only GitHub-hosted job; development install/build and bounded local tests; no registry publish or credential inheritance. |
| `catalog-performance.yml` | Tooling | Captures or verifies the catalog benchmark baseline. | Runs the direct Rust harness recorder on a hosted runner and uploads its report. Release calls require verification. |
| `npm-release.yml` | Packaging | Validates versions, requires catalog/Admin quality, builds platform packages, signs artifacts and publishes releases/packages. | GitHub-hosted platform jobs; signing/release and OIDC write permissions confined to publish. |
