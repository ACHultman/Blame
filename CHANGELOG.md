# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, a minor version may change tool names, inputs or outputs.

## [Unreleased]

## [0.1.0] - 2026-12-24

The first tagged release. The server existed on `main` for a few hours before this, untagged. The Fixed and Security entries are relative to that.

### Added

- `who_to_blame`: registrar, hosting network, mail operator and their abuse contacts for a domain, IP address, email address or URL, from RDAP and DNS.
- `parse_email_headers`: works out which address delivered a message from its `Received` chain. Offline.
- `draft_abuse_report`: lays out evidence you supply in a report addressed to the right abuse desk. It does not send anything.
- `server.json` for the MCP Registry, as a metadata-only entry. The package is not on npm.
- An offline end-to-end script (`npm run e2e`) and a valid-call audit that checks every tool result against the output schema the server publishes.
- CI on Linux, macOS and Windows, an mcp-pedant audit that fails on any finding, and an install-from-git check on npm 10, 11 and 12.

### Changed

- Node 22 or later is required. `main` briefly said 20, which reached end of life in April 2026 and is no longer tested.
- `npm run e2e` is now the offline check. The live one is `npm run e2e:live`.

### Fixed

- `parse_email_headers` could block the whole server for minutes on a crafted `Received` header. Three regular expressions backtracked quadratically: 80 kB of hex digits took 14 seconds, and the tool accepts 256 kB. Parsing is now linear.
- `draft_abuse_report` defanged evidence that was already defanged. `hxxps://example[.]com` came out as `hxxps[://]example[[.]]com`. Defanging is now idempotent, and a URL given once live and once defanged is listed once.
- A lookup that shared an in-flight request with a cancelled call was reported as cancelled too. It now makes its own request.

### Security

- Outbound connections are pinned to the address that was checked. Before, only the hostname in a URL was checked, so a hostile RDAP record could name a public-looking host that resolved to a loopback, private or link-local address. See [SECURITY.md](SECURITY.md).

[Unreleased]: https://github.com/ACHultman/Blame/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ACHultman/Blame/releases/tag/v0.1.0
