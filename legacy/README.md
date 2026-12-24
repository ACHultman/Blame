# blame.sh (2022)

The original. A bash script I wrote for a SENG 460 lab at UVic that finds abuse
and admin contact information for a given domain, email, or IP address.

    ./blame.sh <domain|ip|email>

It writes its findings to `logfile.txt` in the current directory.

It is kept here exactly as it was last committed, for the record. It shells out
to `whois`, `dig` and `nslookup` and greps the output, and it wants GNU `grep`
and `head` (`grep -P`, `head -c -1`), so it runs on Linux and mostly does not
on macOS. The MCP server in the root of this repository is what it grew into.
