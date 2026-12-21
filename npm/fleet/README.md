# Sponzey Fleet

Run signed jobs and repeatable runbooks on servers you manage. Agents connect outbound to a self-hosted Controller. In Web Admin you can review targets, approve jobs, inspect results and trace who requested each action.

[Setup guide](https://github.com/sponzey-dev/Fleet#readme) · [한국어 안내](https://github.com/sponzey-dev/Fleet/blob/main/README.ko.md) · [Releases](https://github.com/sponzey-dev/Fleet/releases) · [Report an issue](https://github.com/sponzey-dev/Fleet/issues)

## Install and try Fleet

```sh
npm install -g @sponzey/fleet
fleet --version
```

```sh
fleet demo
```

The demo starts a temporary Controller and Agent on your machine, runs a sample job and prints a Web Admin URL. It removes the temporary data when it finishes. Use HTTPS for shared or long-running installations.

For a project-local installation, run `npm install @sponzey/fleet` and then `npx fleet --help`. If a global installation leaves `fleet` off your PATH, add the directory printed by `echo "$(npm prefix -g)/bin"` to your shell's PATH.

## Supported platforms

The npm launcher selects the matching Rust binary. Leave optional dependencies enabled.

| System | ARM64 | x64 |
| --- | --- | --- |
| macOS | [Apple silicon](https://www.npmjs.com/package/@sponzey/fleet-darwin-arm64) | [Intel](https://www.npmjs.com/package/@sponzey/fleet-darwin-x64) |
| Linux with glibc | [ARM64](https://www.npmjs.com/package/@sponzey/fleet-linux-arm64) | [x86-64](https://www.npmjs.com/package/@sponzey/fleet-linux-x64) |

Windows packages are unavailable. For Linux services, follow the [service installation guide](https://github.com/sponzey-dev/Fleet/blob/main/docs/service-install.md) to install the native binary. Standalone archives include [signed checksums](https://github.com/sponzey-dev/Fleet/blob/main/docs/release-gate.md).

## Upgrading to 0.1.14

Standalone downloads now use a [new checksum verification key](https://github.com/sponzey-dev/Fleet/blob/v0.1.14/docs/release-notes-mvp.md#release-signing-key). Keep the previous key for checking v0.0.20 archives.

Back up the Controller and finish pending jobs before upgrading the Controller and Agents together. Protocol v2 rejects v1 connections. Check uncertain results on the target before submitting a replacement job.

This release adds personal administrator accounts, separate target selection for Run and Runbooks, and storage checks before jobs start. See the [release notes](https://github.com/sponzey-dev/Fleet/blob/main/docs/release-notes-mvp.md) for recovery limits and the [security guide](https://github.com/sponzey-dev/Fleet/blob/main/docs/security.md) for deployment guidance.

## Building from source

In a [Fleet checkout](https://github.com/sponzey-dev/Fleet), run `cargo build -p fleet-cli` and `npm test --workspace @sponzey/fleet`. The launcher checks an explicit `FLEET_BIN` override, then the local debug build, then the platform package. Maintainers can find the [publishing checklist](https://github.com/sponzey-dev/Fleet/blob/main/docs/npm-trusted-publishing.md) in the repository.

## License

[AGPL-3.0-only](https://github.com/sponzey-dev/Fleet/blob/main/LICENSE) · [Source code](https://github.com/sponzey-dev/Fleet) · [License notes](https://github.com/sponzey-dev/Fleet/blob/main/docs/license.md)
