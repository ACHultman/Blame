# Blame

[![CI](https://github.com/ACHultman/Blame/actions/workflows/ci.yml/badge.svg)](https://github.com/ACHultman/Blame/actions/workflows/ci.yml)

Figure out who to yell at.

**Try it in a browser: <https://achultman.github.io/Blame/>.** The page has no backend, so nothing you paste reaches me: a lookup goes from your browser to public registries and a DNS resolver you choose, and the page lists each host before it contacts any. Email headers are parsed in the page and are never sent anywhere.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 640px)" srcset=".github/readme/hero-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/hero-dark.svg">
  <source media="(max-width: 640px)" srcset=".github/readme/hero-light-narrow.svg">
  <img src=".github/readme/hero-light.svg" width="836" alt="The Blame MCP server answering who_to_blame for 1.1.1.1. Report to: the network operator, APNIC Research and Development, at helpdesk@apnic.net, with what that contact is for, confidence high, and the RDAP source. Then the address itself: the 1.1.1.0/24 network registered to APNIC, a registry remark that Cloudflare abuse reports go to resolver-abuse@cloudflare.com, and AS13335 Cloudflare announcing it. Then a caveat that an IP address identifies a network and not a person, and a closing line saying nothing was sent to the target.">
</picture>

Blame is a small [MCP](https://modelcontextprotocol.io) server. You give it a domain, an IP address, an email address, or a URL. It tells you who is responsible for it (registrar, hosting network, mail operator) and where their abuse desk is. Then it helps you write a report that the abuse desk might actually read.

```sh
claude mcp add blame -- npx -y github:ACHultman/Blame#v0.2.0
```

That needs Node 22 or later. It has no configuration and no credentials. Other clients, npm 12, and what the `#v0.2.0` is for are under [Install](#install).

I wrote the first version in 2022 as a shell script that grepped `whois` output. This is the version I would rather have had: structured lookups over RDAP, honest about what it could not find, and usable by an AI assistant when you paste in a phishing link and ask "who do I report this to?"

It is defensive tooling. It reads public registration data and arranges text. It never connects to, scans, or probes the thing you are asking about.

## What it looks like

You paste a suspicious address into your assistant and ask who is behind it. The assistant calls `who_to_blame` with `{"target": "1.1.1.1"}`. This is the real response, captured from a live run on 2026-12-24:

```text
Who to blame for 1.1.1.1

Report to:
1. Network operator: APNIC Research and Development <helpdesk@apnic.net>
   For: Traffic from 1.1.1.1: scans, login attempts, spam, or content hosted there. The operator knows which customer had the address at a given time. Include timestamps with a timezone.
   Confidence: high
   Source: https://rdap.apnic.net/ip/1.1.1.1

Addresses:
  1.1.1.1
    Network: 1.1.1.0/24, APNIC Research and Development, APNIC-LABS, AU [rdap.apnic.net]
    Registry remark: All Cloudflare abuse reporting can be done via resolver-abuse@cloudflare.com
    ASN: AS13335 CLOUDFLARENET - Cloudflare, Inc., US, announces 1.1.1.0/24 [Team Cymru IP-to-ASN, origin.asn.cymru.com]

Caveats:
- An IP address identifies a network, not a person. It may be a shared host, a VPN exit, or a compromised machine whose owner has no idea. Report the behaviour and let the operator work out who.

Retrieved 2026-12-24T06:51:15.832Z. Registration data only. Nothing was sent to the target.
```

I like this example because it is slightly awkward. The block is registered to APNIC's research group, Cloudflare announces it, and the address Cloudflare actually wants you to use is in a free-text remark. The server reports all three and says where each came from. It does not pick a winner it cannot justify.

A domain gets more. This is `{"target": "namecheap.com"}`, same run, with the per-address detail trimmed where marked:

```text
Who to blame for namecheap.com

Report to:
1. Hosting network: Cloudflare, Inc. <abuse@cloudflare.com, +1-650-319-8930>
   For: Whatever namecheap.com serves from 104.19.251.10, 104.19.250.10: phishing pages, malware, or attack traffic. The network operator can take the server offline.
   Confidence: medium. Cloudflare is a reverse proxy here. This is the published abuse contact for the address, but the content lives on an origin server that only Cloudflare can identify. Report to Cloudflare and ask them to pass it on.
   Source: https://rdap.arin.net/registry/ip/104.19.251.10
2. Registrar: NameCheap, Inc. <abuse@namecheap.com, +1.6613102107>
   For: The domain namecheap.com itself: phishing, malware distribution, or a name registered to impersonate someone. The registrar can suspend the domain. It does not host the content.
   Confidence: high
   Source: https://rdap.verisign.com/com/v1/domain/namecheap.com
3. Mail network: Namecheap, Inc. <abuse@namecheaphosting.com, +1-323-375-2822>
   For: Mail handled for namecheap.com by mx1.jellyfish.systems. This is where the domain receives mail. It is not proof of where a given message was sent from.
   Confidence: high
   Source: https://rdap.arin.net/registry/ip/162.255.118.9

Domain: namecheap.com
  Registrar: NameCheap, Inc. (IANA ID 1068)
  Dates: registered 2000-08-11, expires 2032-08-11
  Registrant: redacted, listed as "Privacy service provided by WITHHELD FOR PRIVACY LLC"
  Nameservers: edns3.registrar-servers.com, edns4.registrar-servers.com, edns4.ultradns.biz, edns4.ultradns.com
  Status: client transfer prohibited, server delete prohibited, server transfer prohibited, server update prohibited
  Source: https://rdap.verisign.com/com/v1/domain/namecheap.com, https://rdap.namecheap.com/domain/NAMECHEAP.COM

[... addresses, networks and ASNs for each of the three IPs ...]

Mail: MX mx1.jellyfish.systems (5), mx2.jellyfish.systems (10)

Caveats:
- The registrant's identity is redacted. That is the norm since 2018 and says nothing about the owner's intent. You do not need it: the registrar knows who its customer is, and its abuse contact is the channel for reaching them.
- namecheap.com is served through Cloudflare, which fronts other people's servers. The real host is hidden behind it.

Retrieved 2026-12-24T06:51:15.931Z. Registration data only. Nothing was sent to the target.
```

Nobody is accusing Namecheap of anything. A registrar's own domain just happens to exercise every code path: a registrar, a privacy service, a reverse proxy, and a mail host on a different network.

The same data comes back as structured JSON (`structuredContent`, validated against the tool's published output schema) for clients that would rather not parse prose.

And if you ask about something nobody owns:

```text
192.168.1.1 is a private address (RFC 1918), in 192.168.0.0/16. Nobody on the public internet is registered as responsible for it, so there is no one to report it to. If it showed up in your logs, it came from inside your own network or was rewritten by NAT or a proxy on the way in. Look for the public address the traffic arrived from (your firewall or the X-Forwarded-For header may have it) and ask again with that.
```

## Tools

There are three. I tried to think of a fourth and could not justify it.

**`who_to_blame`** takes one target. It accepts domains, IPv4 and IPv6 addresses, email addresses, and URLs, including defanged ones like `hxxps://evil[.]example/login`, because that is how they arrive in real tickets. It converts internationalized names to punycode and warns about lookalikes. It refuses private, reserved and special-use targets with an explanation instead of a stack trace, and it is not fooled by `http://2130706433/`.

**`parse_email_headers`** takes raw email headers and works out which address actually delivered the message. The From line is whatever the sender typed. The `Received` chain is more useful, but only the top of it, the part your own mail system wrote. This tool reads from that end and stops at the first public address a receiving server recorded. It does not move past that address because of anything the sender could have typed: a HELO name, a `Received-SPF` header below the hand-off, or a `Received` line further down. When it cannot rule the alternative out it says so, names the alternative and the condition under which it would be true, and lowers its confidence. Each hop is marked as observed, assumed or claimed, with the delay since the hop before. It makes no network requests at all.

**`draft_abuse_report`** takes a target, an incident type, your description, and your evidence (URLs, timestamps, headers, log lines). It looks up the right recipient and lays the evidence out in a plain, calm report, with a section showing how the recipient was identified. It defangs URLs. It flags timestamps with no timezone. It will not draft anything if you give it no evidence, and it does not send email. What it adds is structure and an address. It adds nothing about the incident that you did not tell it.

All three are annotated `readOnlyHint: true`.

Inputs are strict. A parameter a tool does not know is refused with an error that names it (`Unrecognized key: "hedaers"`), not dropped: a misspelled optional field would otherwise produce a confident answer to a different question. Errors come in two kinds. The ones this server expects, such as a private address, a registry that answered 500 or a resolver that timed out, are sentences written to be read. Anything else is a bug: the detail goes to the server's stderr and the model is told only that something went wrong inside the server.

## Install

Node 22 or later. CI runs 22, 24 and 26 on Linux, 24 on macOS and Windows.

The package is not on npm, so it runs from this repository. The commands below pin the `v0.2.0` tag, so what you run tomorrow is what you read today. Releases are listed in the [changelog](CHANGELOG.md).

### Claude Code

```sh
claude mcp add blame -- npx -y github:ACHultman/Blame#v0.2.0
```

### Claude Desktop

Add this to `claude_desktop_config.json` (Settings, Developer, Edit Config) and restart the app:

```json
{
  "mcpServers": {
    "blame": {
      "command": "npx",
      "args": ["-y", "github:ACHultman/Blame#v0.2.0"]
    }
  }
}
```

### Anything else

It is a stdio server with no configuration and no credentials. It reads no environment variables and keeps no files, so there is no path to get wrong. The only arguments are `--version` and `--help`. Anything else exits with code 2 instead of starting a server that waits on stdin. Any MCP client that can launch a command will do. The command is `npx -y github:ACHultman/Blame#v0.2.0`. To poke at it by hand:

```sh
npx @modelcontextprotocol/inspector --cli npx -y github:ACHultman/Blame#v0.2.0 \
  --method tools/call --tool-name who_to_blame --tool-arg target=example.com
```

### Three things to know about running from GitHub

The first launch is slow. npm has to clone the repository, install the build tools, and compile. With an empty npm cache that took between 6 and 13 seconds on my machine when I measured it for 0.1.0, which is long enough for some clients to give up on the server. Run `npx -y github:ACHultman/Blame#v0.2.0 --version` once in a terminal first. After that it starts in a second or two.

npm 12 refuses git dependencies unless told otherwise (`EALLOWGIT`). On npm 12, add `--allow-git=root` after `-y`: `npx -y --allow-git=root github:ACHultman/Blame#v0.2.0`. npm 10 and 11 accept the flag and ignore it, so it is safe to leave in.

Pin a tag or a short commit SHA, not a full one. `#v0.2.0` and a 7 or 12 character SHA work everywhere. A full 40 character SHA fails on npm 10 with "GitFetcher requires an Arborist constructor to pack a tarball". npm 11 and 12 do not have the problem, but Node 22 ships npm 10. Leaving the `#` part off entirely runs whatever is on `main`.

I tested these on npm 10.9.11, 11.17.0 and 12.2.3. CI installs from git with all three on every change.

If either of those annoys you, clone it:

```sh
git clone --branch v0.2.0 https://github.com/ACHultman/Blame.git
cd Blame
npm install          # also builds
claude mcp add blame -- node "$PWD/dist/index.js"
```

## The web app

<https://achultman.github.io/Blame/> is the same analysis in a browser. It is built from the same `src/` as the server (the lookup, header and report code has no Node dependencies, and a test keeps it that way), and a parity test runs the page's bundle and the compiled server against the same recorded answers and compares the results whole.

What a browser changes:

- **Who sees your query.** There is no server of mine. For an IP address the page contacts the regional registry that holds it and the DNS resolver you picked. For a domain it contacts the TLD's registry, the resolver, and then whichever regional registries hold the addresses that came back. The page prints that list before you press the button, and the lookup is held to it. Headers contact no one.
- **DNS.** A page cannot do DNS. It asks Cloudflare or Google over HTTPS, your choice, or you can turn DNS off and get the registry answer alone.
- **Which registries answer.** A page can only read answers from servers that allow it (CORS). On 2026-12-24 all five regional registries did. Of the 379 domain registry servers IANA lists, 270 answered my test with a usable CORS header, 98 more are aliases of the same GoDaddy Registry server as 106 that did, which rate-limited me before I reached them, and 11 did not allow it or could not be reached. The 11 cover `.tz`, `.ng`, `.na`, `.cr`, `.uz`, `.rw`, `.fj` and five brand TLDs. For those the page says so before the lookup and prints the `npx` command that asks the server instead.
- **The registrar hop.** The server follows the registry's link to the registrar's own RDAP server for registrant details. The page does not: the set of registrars is open-ended, and its Content-Security-Policy is not. The registrar's name and abuse contact come from the registry and are unaffected.
- **No fresh registry map.** The page carries a copy of IANA's bootstrap files from the day it was built. `npm run registries` in `web/` refreshes it, slowly.

The page's Content-Security-Policy allows scripts and styles from itself only, and connections to 375 named hosts: 368 domain registries, the five regional registries, `cloudflare-dns.com` and `dns.google`. No wildcards. It turns on Trusted Types with no policy, so nothing in the page can parse HTML. Everything pasted and everything fetched is written into text nodes. There are no analytics, cookies, storage, third-party scripts or fonts. GitHub Pages serves the files, so GitHub sees the page load, as with any site hosted there. It cannot send headers such as `frame-ancestors`, which a `<meta>` policy is not allowed to set, so the page can be framed.

The drafted report defangs addresses and URLs outside the quoted evidence, and the `mailto:` link opens your own mail client. The page cannot send mail.

The whole site is 309 kB, 102 kB gzipped. Almost half of the script is the Public Suffix List, which is how it tells `example.co.uk` from `co.uk`.

```sh
npm ci && cd web && npm ci
npm run build      # web/dist, and a size report
npm test           # build, parity and unit tests, then Playwright in Chromium, Firefox and WebKit
npm run live       # the deployed site against real registries. Run it rarely.
```

## How it works

**RDAP, not WHOIS.** WHOIS is free-form text over port 43, with a different layout for every registry. The 2022 script handled this with `grep 'Abuse'`, which works until it does not. RDAP is the replacement: the same data as JSON over HTTPS, with defined fields and roles. ICANN retired the WHOIS requirement for gTLD registries and registrars in January 2025, so this is also where the data now lives.

**Finding the right server.** There is no single RDAP server. IANA publishes bootstrap files at `data.iana.org/rdap` that map each TLD and each IP block to the server that is authoritative for it: Verisign for `.com`, ARIN or RIPE or APNIC or LACNIC or AFRINIC for addresses. Blame fetches those files, caches them for a day, and goes straight to the source. If IANA is unreachable it falls back to `rdap.org`, a public redirector that does the same lookup.

**What a lookup does.** For a domain: ask the registry about the registrable domain (`example.co.uk`, not `mail.example.co.uk`), follow the registry's link to the registrar's own RDAP server for registrant details, resolve A and AAAA records and ask the regional registry who owns each address, and resolve MX to find the mail operator. For each address it also asks Team Cymru's DNS service which AS announces it, because the organization an address is registered to and the network that routes it are not always the same. These run concurrently and fail independently. If the registrar's server is down you still get the hosting network, and the response says which lookup failed and why.

**"Redacted for privacy."** Since 2018 most registrant details are withheld, either by the registrar or by a privacy service. People read this as suspicious. It is the default, and you do not need the registrant anyway. The registrar knows who its customer is, is required by its ICANN accreditation to publish an abuse contact and investigate reports, and can suspend the domain. The hosting network can take the server offline. Those two contacts are almost never redacted, and they are what Blame leads with. It reports redaction as a fact, not as an obstacle.

**Confidence.** Each contact carries a confidence level. It is `high` when the registry publishes an explicit abuse contact. It drops to `medium` when the address belongs to a reverse proxy such as Cloudflare, because the proxy is not the host. It drops to `low` when there is no abuse contact and the best available is a technical contact, or when the "registrar" is really the registrar of a platform like `pages.dev` that will not be suspended over one customer.

**Manners.** RDAP servers are a public service run by registries. Requests to the same host are spaced at least 250 ms apart. Each attempt has a 6 second timeout, with at most two retries on timeouts, 429 and 5xx, honoring `Retry-After`. Responses are cached in memory for an hour. A whole `who_to_blame` call is capped at 20 seconds. The client identifies itself in its User-Agent.

**Not trusting the registry either.** RDAP responses contain URLs that the server then fetches. It only follows HTTPS URLs to public hostnames, follows redirects by hand so each hop gets the same check, and caps response size at 2 MB. A public-looking hostname can still resolve to `127.0.0.1`, so the check that counts is made on the address the socket is about to connect to: the name is resolved once, anything that is not a public address is thrown away, and the connection only gets what is left. [SECURITY.md](SECURITY.md) says what that does and does not cover.

## Limits and non-goals

It does not cover every TLD. A registry has to publish an RDAP server for this to work, and several large country-code registries do not: `.de`, `.io`, `.co`, `.ru`, `.cn`, `.jp`, `.eu` and `.us` were all absent from IANA's bootstrap file when I checked in December 2026. For those you still get the hosting network and mail operator, plus a note pointing at the registry's WHOIS. I chose not to shell out to `whois` as a fallback. Parsing that text is the problem this project exists to stop having.

It cannot see behind a reverse proxy. If a site sits behind Cloudflare, the answer is Cloudflare, with a note saying so.

The lists of known reverse proxies and mail providers are short and hand-maintained. They only add labels and caveats. Contact details always come from the registries.

Header analysis is a heuristic. It is confident when the receiver's own SPF record agrees with the first public address in the chain, and for Exchange Online's layout, which I have not been able to check against a live mailbox. Otherwise it answers with medium confidence and shows its reasoning. A forwarder or a relay you run yourself will be named as the origin, with a note saying that is what it might be: I would sooner under-reach than name a network on a sender's say-so.

It finds desks, not people. Where a registry record names a private individual, their name, mailbox and phone number are left out, and the result says that something was withheld.

It looks up at most three addresses for a domain and one for its primary MX, and tells you when there were more.

The cache is in memory. Restart the server and it forgets.

Things it will not do, on purpose: port scan, fetch the target's web pages, check blocklists, send the report for you, or guess at a person's identity. An abuse contact is a role mailbox. That is the right level of blame.

## Development

```sh
npm install
npm run check      # lint, typecheck, server.json schema, tests, packed-tarball smoke test
npm run e2e        # the built server over stdio, offline
npm run e2e:live   # the built server over stdio, looking up real targets
npm run pedant     # audit the built server with mcp-pedant
npm run mcpb       # build the MCP Bundle the release workflow attaches
```

The unit tests never touch the network. They run against real RDAP responses recorded into `test/fixtures`, and the test setup replaces `fetch` and the DNS resolver with stubs that throw, so a test that tries to cheat fails. One of them calls every tool with valid arguments through a real MCP client and checks each result against the output schema the server published, with a strict validator.

The tests that go through the protocol run twice, once in each protocol era (2026-07-28 and the 2025 handshake), in memory and against the compiled binary over real stdio. The test run compiles `dist/` first, so none of them skips itself. `npm run smoke` packs the project, installs the tarball in an empty directory and holds a session against what got installed.

`npm run e2e` starts the built server as a child process and exercises the parts that need no network: the header parser, the refusals, and the protocol surface. `npm run e2e:live` is the opposite. It looks up live targets at all five regional registries and validates every result against the published schemas, which is how the output above was captured. Pass your own targets with `npm run e2e:live -- example.org 9.9.9.9`.

CI also audits the built server with [mcp-pedant](https://github.com/ACHultman/mcp-pedant), my MCP server reviewer, and fails on any finding of severity low or above. It currently has none.

The server is built on the official TypeScript SDK (`@modelcontextprotocol/server` v2), with [tldts](https://github.com/remusao/tldts) for the Public Suffix List and [zod](https://zod.dev) for schemas. [CONTRIBUTING.md](CONTRIBUTING.md) says what kinds of changes I will take.

## Where this came from

In March 2022 I wrote [`blame.sh`](legacy/blame.sh) for a security course at UVic. It took a domain, an IP or an email address, ran `whois`, `dig` and `nslookup`, grepped for lines containing "Abuse", and wrote what it found to `logfile.txt`.

It is still here, unmodified, in [`legacy/`](legacy/). The idea was sound. The name was the best part, so I kept it.

## Related

- [mcp-pedant](https://github.com/ACHultman/mcp-pedant): the reviewer. It audits an MCP server and cites the spec for each finding.
- [mcp-stickler](https://github.com/ACHultman/mcp-stickler): the proxy. It sits between a client and a stdio server and enforces a policy.
- [careful-mcp-server](https://github.com/ACHultman/careful-mcp-server): the starter. It writes a TypeScript MCP server that passes the review.
- [claude-plugins](https://github.com/ACHultman/claude-plugins): the marketplace. It installs my MCP servers as Claude Code plugins.

## Licence

MIT. See [LICENSE](LICENSE).
