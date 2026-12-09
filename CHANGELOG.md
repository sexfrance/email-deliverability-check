# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-10

### Added

- `email-check.sh`: MX, SPF (with the 10 DNS lookup count across includes and
  an IPv4 evaluation for the sending IP), DKIM (common selectors, key size),
  DMARC (policy, pct, reports, inherited policy), reverse DNS with forward
  confirmation, and five DNS blocklists with an RFC 5782 self-test.
- A score out of 100 and a plain fix for each problem.
- `--ip auto`, `--selector`, `--api` and `--json` (with `--api`).
- Exit codes for scripts and CI.
