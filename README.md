<p align="center"><img src="assets/banner.png" alt="email-deliverability-check: Why does my email go to spam?" width="100%"></p>

# email-deliverability-check: SPF, DKIM, DMARC, PTR and blocklist checker in bash

Why does my email go to spam? This script checks the DNS records that decide it, for any domain and the IP address your mail server sends from:

- **MX**: which servers receive mail for the domain, and whether they resolve
- **SPF**: one valid record, **the 10 DNS lookup limit** (counted across every `include:`), how it ends (`-all`, `~all`), and whether your IP may send
- **DKIM**: is there a key, and how big is it (1024 / 2048 bit)
- **DMARC**: policy (`none`, `quarantine`, `reject`), reports, inherited policies
- **Reverse DNS (PTR)**: does your IP have a host name that points back to it (forward-confirmed rDNS)
- **Blocklists (DNSBL)**: SpamCop, PSBL, Mailspike, UCEPROTECT and Spamhaus ZEN

You get a score out of 100 and a plain fix for every problem.

by VeloRDP ([velordp.cloud](https://velordp.cloud))

```bash
curl -fsSL https://velordp.cloud/email-check.sh | bash -s -- example.com
```

<p align="center"><img src="assets/demo.png" alt="email-deliverability-check example" width="90%"></p>

Pure bash and `dig`. It runs on your own machine and asks nothing but DNS: no account, no API key, no data sent to us. Add `--api` if you prefer the hosted checker.

## Quick start

```bash
# A domain
bash email-check.sh example.com

# A domain and the IP your mail server sends from (adds PTR and blocklists)
bash email-check.sh example.com --ip 203.0.113.7

# Find this machine's public IPv4 automatically (asks OpenDNS)
bash email-check.sh example.com --ip auto

# Check a specific DKIM selector (the s= value of a DKIM-Signature header)
bash email-check.sh example.com --selector s1
```

Without downloading anything:

```bash
curl -fsSL https://velordp.cloud/email-check.sh | bash -s -- example.com --ip 203.0.113.7
```

Read it before you run it (good practice for any script from the internet):

```bash
curl -fsSLO https://velordp.cloud/email-check.sh
less email-check.sh
bash email-check.sh example.com
```

Plain curl, using the hosted checker (text, or JSON with `&format=json`):

```bash
curl "https://velordp.cloud/tools/email-check?domain=example.com&ip=203.0.113.7"
```

Web version: [velordp.cloud/tools/email-check](https://velordp.cloud/tools/email-check).

## Example output

```text
$ bash email-check.sh example.org --ip 203.0.113.7
Email deliverability check  example.org  (sending IP 203.0.113.7)

[PASS] Mail servers (MX): 2 mail server(s) found, and every one resolves.
       Priority 10: mx1.example.org (198.51.100.10)
       Priority 20: mx2.example.org (198.51.100.11)

[FAIL] SPF: The record needs more DNS lookups than receivers allow.
       DNS lookups: 12 of 10
       Ends with: ~all
       Result for 203.0.113.7: pass (matched ip4:203.0.113.7 in example.org)
       Fix: Your record needs 12 DNS lookups; receivers stop at 10 and then
       treat SPF as broken. Remove include: entries for services you no
       longer use, or list fixed servers as ip4:/ip6: ranges (those cost no
       lookup).

[PASS] DKIM: DKIM key found (1 selector(s)).
       Selector s1: 2048-bit RSA key

[WARN] DMARC: Policy none.
       Fix: p=none only monitors: mail that fails is still delivered, so
       others can send as you. Once your reports look clean, move to
       p=quarantine.

[PASS] Reverse DNS (PTR): 203.0.113.7 points to mail.example.org, which points back.

[PASS] Blocklists: 203.0.113.7 is on none of the 5 lists that answered.

Score: 78/100 (Needs work)
```

## The checks, and how they are scored

| Check | Points | Pass when |
| --- | --- | --- |
| MX | 15 | at least one MX, and every MX host resolves |
| SPF | 20 | exactly one `v=spf1` record, at most 10 lookups, ends with `-all` or `~all`, and (with `--ip`) the IP is allowed |
| DKIM | 20 | a key under your selector or a common one, 2048 bits or more (1024 is a warning) |
| DMARC | 20 | `p=reject` (quarantine and none score less), `pct=100` |
| PTR | 10 | (with `--ip`) the IP has a PTR whose name resolves back to it, and it does not look like a generic provider name |
| Blocklists | 15 | (with `--ip`) not listed on any list that answered |

The score is the points earned over the points of the checks that ran. A check that could not run (a DNS timeout, a list that refused the query) is shown as `[INFO]` and left out of the score: a failed lookup is never reported as a missing record.

**SPF lookup counting** follows RFC 7208 section 4.6.4: `include`, `a`, `mx`, `ptr`, `exists` and `redirect` each cost one lookup, across the whole chain of included records, and more than 10 is a permanent error at the receiver. `ip4:` and `ip6:` cost nothing.

**DKIM selectors**: DNS cannot list them, so the script tries the selector you give and 16 common ones (`default`, `google`, `selector1`, `selector2`, `k1`, `k2`, `s1`, `s2`, `dkim`, `mail`, `smtp`, `fm1`, `protonmail`, `zoho`, `sig1`, `mxvault`). "Not found" under the common names is not proof you have no DKIM.

**Blocklists**: each list is first asked about its test entry (127.0.0.2, RFC 5782), so a dead or refusing list is reported as "not checked", never as a listing. Spamhaus refuses queries that come through large public resolvers (8.8.8.8, 1.1.1.1); through your own resolver it answers. Spamhaus's free use is for low-volume, non-commercial lookups. Spamhaus PBL answers (127.0.0.10 and .11) mark ranges not meant to send mail directly, which is a policy, not abuse, so they are not counted as a listing.

## Options

```text
email-check.sh DOMAIN [options]

  -i, --ip IP          the IP address your mail server sends from: adds reverse DNS
                       and blocklist checks. "auto" finds this machine's public IPv4.
  -s, --selector NAME  a DKIM selector to check (repeatable). Common ones are tried too.
      --api            ask the hosted checker (velordp.cloud) instead of running dig here
      --json           with --api: print the JSON answer
  -h, --help           show this help
  -V, --version        show the version
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no check failed (warnings are fine) |
| 1 | at least one check failed |
| 2 | usage error |
| 3 | `dig`/`host` missing, or `--api` could not reach the checker |

Use it in CI or a cron job:

```bash
bash email-check.sh example.com --ip 203.0.113.7 > report.txt || mail -s "Email check failed" you@example.com < report.txt
```

## Requirements

- bash 3.2 or newer (Linux, macOS, WSL)
- `dig` (Debian/Ubuntu: `sudo apt install dnsutils`, Fedora/RHEL: `sudo dnf install bind-utils`, Alpine: `apk add bind-tools`, macOS: built in). `host` works as a fallback.
- `openssl` (optional) for exact DKIM key sizes; without it the size is estimated from the key length.
- `curl` or `wget` only for `--api` and `--ip auto`.

IPv6 sending addresses: the PTR check works; SPF evaluation and blocklists are IPv4 only in the script (the hosted checker evaluates SPF for IPv6 too: `--api`).

## Common fixes

```text
# SPF: one record, your server plus your mail provider
example.com.         TXT  "v=spf1 mx ip4:203.0.113.7 include:_spf.your-provider.example -all"

# DMARC: start by monitoring, then tighten
_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"

# PTR: set by whoever owns the IP (your hosting provider); the name must point back
mail.example.com.    A    203.0.113.7
```

Running your own mail server? Many hosting providers block outgoing port 25 by default against spam and open it on request; ports 465 and 587 (sending through a provider) are usually open.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
