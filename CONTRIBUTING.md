# Contributing

Thanks for helping. The goal is to keep this small: one bash script that
needs nothing but `dig` (or `host`) and the usual system tools.

## Reporting a problem

Open an issue with:

- the command you ran and its full output (you may replace your domain and IP),
- your OS, `bash --version` and `dig -v`,
- what you expected instead, ideally with the DNS record involved
  (`dig +short TXT example.com`).

## Pull requests

1. Keep the script working on bash 3.2 (macOS) and newer: no associative
   arrays, no `mapfile`, no `${var,,}`, no GNU-only `sed` syntax (`\|`).
2. A failed DNS lookup must never be reported as a missing record or a
   listing: report it as "not checked".
3. Advice must be accurate and plain: say what is wrong and what to do.
4. Run the same checks as CI before you push:

   ```bash
   bash -n email-check.sh
   shellcheck -x email-check.sh
   bash email-check.sh example.com
   ```

5. Add a line to `CHANGELOG.md` under "Unreleased".

## Blocklists

Only add lists that allow free DNS queries at low volume, and link their
usage terms in the pull request.
