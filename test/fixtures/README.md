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
