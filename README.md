# SSH Log Analyzer

A Python command-line tool that parses SSH authentication logs and flags suspicious activity by source IP. It uses only the Python standard library and requires Python 3.9 or later.

## Detections

- **`BRUTE_FORCE`** — five or more failed SSH logins from one IP address in any inclusive 60-second window.
- **`COMPROMISED`** — a successful login from that same IP at or after a qualifying brute-force burst and within the following 10 minutes. This is a signal for review, not proof of compromise.
- **`PASSWORD_SPRAY`** — failed logins using at least 10 distinct usernames from one IP within a 30-minute window.

The analyzer recognizes SSH `auth.log`-style lines for failed or accepted password, public-key, and keyboard-interactive authentication. Findings include the source IP, flags, and failed/successful attempt totals.

## Usage

Analyze a system authentication log:

```bash
python3 analyzer.py /var/log/auth.log
```

Write findings to JSON:

```bash
python3 analyzer.py /var/log/auth.log --json report.json
```

Supply a year for yearless syslog timestamps:

```bash
python3 analyzer.py /var/log/auth.log --year 2025
```

Run the built-in tests:

```bash
python3 analyzer.py --test
```

Generate a synthetic log locally for a test run:

```bash
python3 analyzer.py --generate fake.log --count 10000
python3 analyzer.py fake.log
```

The generated log and JSON report are local test outputs; they are not included in this repository.

## Limitations

- ISO timestamp timezone offsets are ignored. Do not interpret the report as timezone-normalized event timing.
- Alerts are heuristic indicators and need manual verification against the original logs and host/account context.
- The parser targets SSH daemon authentication log formats. Other log formats or authentication mechanisms may not be recognized.
- Yearless syslog timestamps use the log file's modification time to resolve the year unless `--year` is supplied.

Do not commit real logs, tokens, passwords, or other secrets. Authentication logs can contain usernames and IP addresses.

## AI assistance

This project was built with AI assistance.

## Demo output
Sample run on a synthetic log:
```
IP           FAILED  OK  FLAGS
192.0.2.1         5   1  BRUTE_FORCE,COMPROMISED
192.0.2.2        10   0  PASSWORD_SPRAY
```
