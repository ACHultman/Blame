# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, a minor version may change tool names, inputs or outputs.

## [Unreleased]

## [0.1.1] - 2026-12-24

A hardening release. No tool was added or removed and no output field changed, but three things a caller could get away with in 0.1.0 are now refused or reported differently. They are listed first.

### Behaviour changes

- **Unknown tool parameters are refused.** 0.1.0 dropped any parameter it did not know without saying so: `hedaers` was ignored, and a misspelled optional field such as `sendto`, `evidence.url` or `reporter.org` produced a result that quietly left it out. Every tool input, including the nested `evidence` and `reporter` objects, is now strict. The published schemas say `additionalProperties: false`, and such a call comes back as an `isError` result naming the key (`Unrecognized key: "hedaers"`) before anything is looked up. This breaks callers that send extra parameters.
- **Unknown command-line arguments exit with code 2.** `blame-mcp --verison` used to start the server, which then waited on stdin. Anything other than `--version`, `-v`, `--help` or `-h` now prints a message and the usage line to stderr and exits 2.
- **Unexpected errors no longer carry the exception's text.** 0.1.0 answered a bug with "Something went wrong inside the server: " followed by whatever the exception said, and put the same raw text in `failed_lookups[].reason` when one step of a lookup threw. Now the detail goes to stderr and the model gets a fixed sentence. Expected failures (a private address, a registry that answered 500, a lookup that timed out, a report with no evidence) keep the messages they had.
- **Connection failures name an error code, not an exception message.** A failed connection reads "Could not reach rdap.example.net (ECONNREFUSED)." where it used to append the underlying exception's message.

### Fixed

- `--version` and `--help` called `process.exit()` straight after printing, which can cut off output that is still on its way down a pipe. They now write and let the process end. The end-to-end scripts ended the same way and are fixed too.
- A DNS exception with no resolver error code was reported as "DNS lookup failed (unknown error)". It is not a DNS failure, and is now treated as the bug it is.
- The startup line on stderr was printed before the SIGINT and SIGTERM handlers were installed, so a supervisor that waited for it could signal too early and kill the process uncleanly.

### Added

- A release workflow. Publishing a GitHub Release checks that the tag is the version in `package.json`, runs the checks on the tagged commit, builds an MCP Bundle (`npm run mcpb`) and attaches it with a `server.json` carrying the bundle's SHA-256. `server.json` now has a `packages` entry pointing at that bundle, so it is no longer metadata-only. Nothing is published to npm or to the MCP Registry.
- `server.json` is validated against the MCP Registry's JSON Schema in CI (`npm run validate:server-json`, against a vendored copy of the 2025-12-11 schema).
- Tests in both protocol eras. The SDK client defaults to the 2025 handshake, so 0.1.0's tests never sent a 2026-07-28 request. The in-memory suite and a new suite against the compiled binary over real stdio now run once per era. The test run compiles `dist/` first, so the stdio tests cannot skip themselves.
- A packed-tarball smoke test (`npm run smoke`), run in CI on Linux, macOS and Windows.
- A Dependabot config for the GitHub Actions pins and npm.
- `--help` prints a usage line.

### Changed

- The mcp-pedant audit is pinned to v0.2.0 (it was v0.1.0), in CI and in `npm run pedant`, and a test keeps the two in step. The server has no findings under either.
- `"private": true` is gone from `package.json`. Nothing depended on it. This does not publish anything: there is no publish script, workflow or token, and the package still installs from GitHub only.
- `npm run check` now runs the server.json validation and the smoke test, and no longer needs a separate build step.

### Not affected

- Relative paths from the environment. This server reads no environment variables and no files of its own, so there was nothing to fix here.
- `onerror` and signal handling. Both were already in place in 0.1.0. A SIGTERM test now covers the second.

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

[Unreleased]: https://github.com/ACHultman/Blame/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/ACHultman/Blame/releases/tag/v0.1.1
[0.1.0]: https://github.com/ACHultman/Blame/releases/tag/v0.1.0
