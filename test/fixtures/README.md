# Fixtures

Real RDAP responses, recorded on 2026-12-24 from the servers named in each
filename, so the unit tests can run without a network.

Edits made after recording:

- `notices` (terms-of-service boilerplate) removed from every response.
- `bootstrap/dns.json` trimmed from 594 services to the handful of TLDs the tests use.
- `ip-193.0.6.139.ripe.json` had entities of kind `individual` removed. They
  are public registry data, but named staff do not need to live in this repo.

Everything else is as the registry sent it. Cases the registries did not
supply on the day (a network with no abuse contact, an HTTP 503) are derived
from these in the tests themselves, where you can see the modification.

## Not recorded

`headers/` and `hostile/` are synthetic. Nobody sent these messages and no
registry returned these records. The headers use documentation names
(`*.example`) and three well-known public resolver addresses as stand-ins:
8.8.8.8 for the real sender, 1.1.1.1 for the network a forgery points at, and
9.9.9.9 for a third party. `headers/cases.json` says what each one is for and
what the parser must conclude. `hostile/` holds registry records with markup,
a mailto injection, a private individual and lookalike names in them.

`doh/` holds DNS-over-HTTPS answers recorded from Cloudflare and Google on
2026-12-24, unedited.
