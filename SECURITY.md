# Security

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: <https://github.com/ACHultman/Blame/security/advisories/new>. That reaches me privately and keeps the discussion attached to the repository.

Please do not open a public issue for something exploitable. I am one person, so I will not promise a response time. I do read these.

Only the latest release gets fixes.

## What this server is

A local process that an MCP client starts and talks to over stdio. It runs with your privileges. It has no credentials, opens no listening socket, and writes no files. Its cache is in memory and dies with the process.

It makes two kinds of outbound request:

- HTTPS GETs to `data.iana.org`, to the RDAP servers IANA lists, to registrar RDAP servers those registries link to, and to `rdap.org` when IANA is unreachable.
- DNS queries through your system resolver: A, AAAA and MX for the name you asked about, and TXT queries to Team Cymru's `asn.cymru.com` zones.

It never connects to the thing you are asking about. But the parties above, and your DNS resolver, do see what you looked up. If the lookup itself is sensitive, that matters.

## What the web app is

A static page on GitHub Pages, built from this repository. It has no backend. The same lookup and header code runs in your browser.

- It contacts only the hosts in its Content-Security-Policy: the RDAP servers IANA lists for TLDs and address blocks that allow cross-origin requests, `cloudflare-dns.com` and `dns.google`. It shows which of them a lookup will contact before it does, and holds the lookup to that list. Requests carry no cookies and no Referer.
- Email headers are parsed in the page. No request is made. A Playwright test records every request the browser makes while headers are parsed with the network turned off, and expects none.
- It stores nothing: no cookies, no local storage, no service worker.
- Everything pasted or fetched is rendered as text. The policy sets `require-trusted-types-for 'script'` with `trusted-types 'none'`, so in browsers that implement Trusted Types an HTML sink throws. The bundle is also checked in CI for the absence of those sinks.
- `mailto:` links are built only from addresses that match a narrow pattern, each percent-encoded. The page cannot send anything.

Limits: a `<meta>` policy cannot set `frame-ancestors`, and GitHub Pages does not let me send response headers, so the page can be framed by another site. GitHub sees your IP address when the page loads. The registries and the resolver you chose see what you looked up.

## What I treat as hostile

**Tool arguments.** They come from a model, which may be relaying text from a phishing email. Inputs are length-bounded in the schema, parsed without evaluating anything, and never passed to a shell. Private, loopback, link-local, reserved and special-use targets are refused before any request is made, including spellings like `http://2130706433/`.

**Email headers.** A sender controls every header below the hand-off to your mail system, and can write lines there that point at someone else. The parser names the first public address a receiving server recorded and does not move past it on the strength of a HELO name, a `Received-SPF` header or a `Received` line the sender could have supplied. `test/fixtures/headers` holds forgeries built to shift blame onto a third party, and the tests require that the third party is never named as the origin. The parser is linear in its input, capped at 256 kB and 50 hops. It makes no network requests.

**Registry text.** Names, remarks and addresses in a record were typed by whoever registered the thing. Every string is bounded in length, and control characters, bidirectional overrides and zero-width characters are replaced by their code point in brackets before anything else reads them. A name that mixes Latin letters with lookalikes from another alphabet gets a caveat. An email address has to match a narrow pattern or it is dropped, so a record cannot carry `?bcc=` into a report.

**People in registry records.** Where a record names a private individual, the name, personal mailbox and phone number are not returned. A mailbox named for a role (`abuse@`, `noc@`) still is.

**RDAP responses.** A registry record can contain a link to any URL, and the server follows the `related` link to the registrar. Before any request, and again on every redirect, the URL must be HTTPS, have no credentials, and name a public hostname. That is not sufficient on its own, because a hostname can resolve to anything, so the connection is also pinned: the name is resolved once, every address that is not publicly routable is discarded, and the socket connects only to what is left. There is no second resolution for DNS rebinding to win. Redirects are capped at four hops, responses at 2 MB, and each attempt at 6 seconds.

## What is not defended

- **Prompt injection through registry data.** Organisation names, registry remarks and email subjects are attacker-influenced text, and the server returns them to the model because they are the answer. It labels where each came from. It cannot stop a model from treating a remark as an instruction. Your client's judgement is the control here.
- **A lying resolver.** A, AAAA and MX answers are believed. If your DNS is compromised, the blame lands on the wrong network. The connection pinning protects this process, not the correctness of the answer.
- **HTTP proxies.** If Node is configured to send requests through a proxy (`NODE_USE_ENV_PROXY`), the proxy resolves hostnames and the pinning does not apply to what the proxy connects to.
- **Network-specific NAT64 prefixes.** An address in the well-known prefix `64:ff9b::/96` is judged by the IPv4 address embedded in it. A network that uses its own NAT64 prefix looks like ordinary global IPv6, and the embedded address is not inspected.
- **The install path.** `npx github:ACHultman/Blame#v0.1.1` clones this repository and runs its `prepare` script, which is the TypeScript compiler. A tag can be moved by whoever controls the repository. A commit SHA cannot. Pin a short SHA if that distinction matters to you.
- **The report you send.** `draft_abuse_report` arranges evidence you supplied and has not verified any of it. It does not send email.

## Scope

In scope: anything that makes this process connect somewhere it should not, read or write local files, execute code, hang or crash on crafted input, or return a contact that the registry data does not support.

Out of scope: the contents of RDAP records themselves, and rate limiting by registries.
