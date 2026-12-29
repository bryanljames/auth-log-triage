# auth-log-triage

Zero-dependency Python CLI tool that parses SSH/syslog authentication logs, detects brute-force login bursts with a sliding time window, and exports CSV/JSON triage reports.

## Features

* Sliding-window failure burst detection per source IP (--threshold, --window-minutes).
* ANSI-colored terminal summary with automatic TTY detection and --no-color fallback.
* Optional CSV (--output-csv) and JSON (--output-json) exports for downstream triage.
* Standard library only (argparse, re, csv, json, datetime, collections, unittest).

## Usage

```powershell
python auth_log_triage.py --input tests\fixtures\sample_auth.log --threshold 5 --window-minutes 5 --output-csv samples\report.csv --output-json samples\report.json
python auth_log_triage.py --input tests\fixtures\sample_auth.log --no-color
```


## Sample Output
```
AUTH LOG TRIAGE SUMMARY
--------------------------------------------------------------------
  Source File:       tests\fixtures\sample_auth.log
  Failed SSH Logins: 8
  Unique Source IPs: 2
  Flagged (>= 5 failures in 5m): 1

  STATUS     SOURCE IP         TOTAL  MAX_WIN  WINDOW  TARGETED USERS
  ------------------------------------------------------------------
  FLAGGED    192.0.2.10            6        6  max_5m  admin, oracle, root, test
  OK         198.51.100.25         2        2  max_5m  bryan

  CSV  -> samples\report.csv
  JSON -> samples\report.json
```

## Assumptions & Limitations

* Log format: Targets syslog-style sshd Failed password entries; Accepted logins are excluded from failure counts.
* Addressing: IPv4 matching only (IPv6 source addresses are not yet matched).
* Timestamps: Syslog lines omit the year, so --year defaults to the current year (watch out for December/January rollovers).
* Test data: tests/fixtures/sample_auth.log uses synthetic RFC 5737 test IP addresses; samples/report.csv and samples/report.json are sample outputs from that fixture.

## Testing

python -m unittest discover -s tests -t . -v

## Roadmap (v2+)

* Windows Security 4625 CSV/EVTX ingestion adapter.
* IPv6 parsing support.
* Optional GitHub Actions CI workflow running unittest on push.

## Ethical Use Note

For authorized log triage, defensive analysis, and educational testing on owned or permitted systems only.
