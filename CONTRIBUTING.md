# Contributing

This is a small project with one maintainer. Issues are welcome. Pull requests are welcome when they are small.

## Running it

Node 22 or later.

```sh
npm install
npm run check      # lint, typecheck, server.json schema, tests, packed-tarball smoke test
npm run e2e        # the built server over stdio, offline
npm run e2e:live   # the built server over stdio, against real registries
npm run pedant     # mcp-pedant audit of the built server
```

`npm run check` and `npm run e2e` are what CI runs, on Linux, macOS and Windows. `e2e:live` is not in CI because it depends on other people's servers.

The web app lives in `web/` and has its own `package.json` for its build and test tools. It uses the root install for TypeScript, ESLint and Vitest, so run `npm ci` in both places. `npm run check` in `web/` lints, typechecks, builds, runs the parity tests and then Playwright in three browsers. The browser tests answer every outside request from the same recordings as the unit tests.

Unit tests must not touch the network. `test/setup.ts` makes `fetch` and the DNS resolver throw. If a test needs a registry's answer, record it into `test/fixtures` and say in `test/fixtures/README.md` what you removed. Do not commit records that name individual people.

## A useful bug report

For a wrong or missing contact, the most useful thing is the exact target and the output of:

```sh
npm run e2e:live -- --json <target>
```

Say who you expected to see and why. If the registry's own data is wrong, I cannot fix that, but a caveat in the output might be warranted.

For a parsing problem in `parse_email_headers`, write headers that reproduce it using documentation names (`example.org`) and well-known public addresses. Do not post a real message's headers: they name the people who sent and received it.

Security problems go through [SECURITY.md](SECURITY.md), not the issue tracker.

## Changes I will take

- Registries and registrars whose RDAP output is parsed wrongly, with a recorded fixture.
- `Received` header formats the parser misreads, with a sample.
- Additions to the short lists in `src/providers.ts`, when the operator is large and the label is not in doubt.
- Fixes to wording that is wrong or unclear. The tool output is prose and I care about it.

## Changes I will not take

- A WHOIS fallback. Parsing that text is the problem this project exists to stop having.
- Anything that connects to the target: port scans, HTTP fetches, banner grabs, blocklist checks that reveal the query.
- Sending the report. A human reads it first.
- A fourth tool without a strong argument for why the three cannot do it.

## Style

`npm run lint` is strict and CI enforces it. A behaviour change needs a test that fails without it. Add a line to `CHANGELOG.md` under Unreleased.

## Errors

A failure the user or the model can do something about is a `UserError`, a `LookupError` or a `DnsError`, with a message written to be read. Those reach the model word for word. Anything else that is thrown is treated as a bug: logged in full to stderr and reported as one fixed sentence. Do not put an exception's own message into a result.

## Releasing

1. Bump the version in `package.json`, `package-lock.json` and `server.json` (three places in that file), move the Unreleased notes in `CHANGELOG.md` under the new version, and change the pinned tag in `README.md` and `SECURITY.md`. `npm test` fails until they agree.
2. Merge, then tag the merge commit `vX.Y.Z` and push the tag.
3. Publish a GitHub Release for the tag. The Release workflow refuses a tag that is not the version in `package.json`, runs the checks on the tagged commit, builds the MCP Bundle and attaches it with a `server.json` that carries the bundle's SHA-256.

Nothing is published to npm or to the MCP Registry.

## The README picture

The terminal picture at the top of the README is drawn from real output by `scripts/render-hero.mjs`. If you change what the tool prints, run `npm run build && npm run hero`, look at the four files in `.github/readme/`, and commit them. The lookup is live and ends with a timestamp, so it is not checked in CI. The header of the script says what is cut and what styling is added.
