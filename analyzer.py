#!/usr/bin/env python3
"""
SSH Auth Log Analyzer
Python 3.9+ | Standard library only

Usage:
    python3 analyzer.py /var/log/auth.log
    python3 analyzer.py auth.log --json report.json
    python3 analyzer.py auth.log --year 2025
    python3 analyzer.py --generate fake.log --count 10000
    python3 analyzer.py --test

Detection:
    BRUTE_FORCE:
        5+ failed logins from one IP in any inclusive 60-second window.

    COMPROMISED:
        Successful login from the same IP within 10 minutes
        after a qualifying brute-force burst.

    PASSWORD_SPRAY:
        10+ distinct usernames from one IP within 30 minutes.

Timestamp handling:
    The final valid syslog timestamp is anchored to the file mtime.
    Other timestamps are independently assigned to the nearest year.
    Physical line order does not cause false year rollovers.

Storage:
    SQLite-backed event processing.
    JSON findings are written incrementally.
"""

import argparse
import datetime as dt
import ipaddress
import json
import os
import random
import re
import sqlite3
import sys
import tempfile
import unittest


# ============================================================
# CONFIGURATION
# ============================================================

BRUTE_THRESHOLD = 5
BRUTE_WINDOW = 60

COMPROMISE_WINDOW = 600

SPRAY_THRESHOLD = 10
SPRAY_WINDOW = 1800

MAX_REPEAT_COUNT = 2**63 - 1

SQLITE_CACHE_KB = 8192


# ============================================================
# REGULAR EXPRESSIONS
# ============================================================

SYSLOG_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
)

ISO_RE = re.compile(
    r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
)

# rsyslog: "message repeated N times: [ original message]"
RSYSLOG_REPEAT_RE = re.compile(
    r"^\S+\s+sshd(?:-session)?(?:\[\d+\])?:\s*message repeated (\d+) times: \[\s*(.*?)\]\s*$"
)

SSHD_RE = re.compile(
    r"^\S+\s+sshd(?:-session)?(?:\[\d+\])?:\s*(.*)$"
)

REPEAT_RE = re.compile(
    r"last message repeated\s+(\d+)\s+times\b",
    re.IGNORECASE
)

FAILED_RE = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive)(?:/pam)?\b"
)

SUCCESS_RE = re.compile(
    r"^Accepted (?:password|publickey|keyboard-interactive)(?:/pam)?\b"
)

SOURCE_RE = re.compile(
    r"\bfrom\s+(\S+)\s+port\s+(\d+)(?:\s|$)"
)

USERNAME_PREFIX_RE = re.compile(
    r"^(?:"
    r"Failed (?:password|publickey|keyboard-interactive)(?:/pam)? for |"
    r"Accepted (?:password|publickey|keyboard-interactive)(?:/pam)? for "
    r")"
)


# ============================================================
# TIMESTAMP UTILITIES
# ============================================================

def parse_syslog_timestamp(line):
    """
    Extract the yearless syslog timestamp.

    Returns:
        (timestamp_text, remaining_message)

    Returns:
        (None, None) for malformed lines.
    """

    iso = ISO_RE.match(line)

    if iso:
        return iso.group(1), line[iso.end():]

    match = SYSLOG_RE.match(line)

    if not match:
        return None, None

    return (
        match.group(1),
        line[match.end():]
    )


def timestamp_for_year(timestamp_text, year):
    """
    Convert a yearless timestamp into a datetime.
    """

    if timestamp_text[:1].isdigit():
        try:
            return dt.datetime.fromisoformat(
                re.sub(r"Z$", "+00:00", timestamp_text)[:19]
            )
        except ValueError:
            return None

    try:
        return dt.datetime.strptime(
            f"{year} {timestamp_text}",
            "%Y %b %d %H:%M:%S"
        )

    except ValueError:
        return None


class TimestampResolver:
    """
    Resolve syslog timestamps without sequential rollover logic.

    The final valid timestamp in the physical file is anchored
    to the file's modification time.

    Each timestamp is independently resolved against that anchor.
    """

    def __init__(self, anchor):
        self.anchor = anchor

    @classmethod
    def from_file(cls, path, mtime=None, year=None):

        if mtime is None:
            mtime = os.path.getmtime(path)

        modification_time = dt.datetime.fromtimestamp(mtime)

        last_timestamp_text = None

        # First pass: identify the final valid syslog timestamp.
        with open(
            path,
            "r",
            encoding="utf-8",
            errors="replace"
        ) as logfile:

            for line in logfile:

                timestamp_text, _ = parse_syslog_timestamp(line)

                if timestamp_text is None:
                    continue

                # Year 2000 permits validation of February 29.
                if timestamp_for_year(timestamp_text, 2000) is not None:
                    last_timestamp_text = timestamp_text

        if last_timestamp_text is None:

            anchor_year = year or modification_time.year

            return cls(
                dt.datetime(anchor_year, 1, 1)
            )

        if last_timestamp_text[:1].isdigit():
            found = timestamp_for_year(last_timestamp_text, None)
            return cls(found)

        # Explicit year means the year of the final valid line.
        if year is not None:

            anchor = timestamp_for_year(
                last_timestamp_text,
                year
            )

            if anchor is None:
                raise ValueError(
                    f"Invalid final timestamp for year {year}"
                )

            return cls(anchor)

        candidates = []

        for candidate_year in (
            modification_time.year - 1,
            modification_time.year,
            modification_time.year + 1
        ):

            candidate = timestamp_for_year(
                last_timestamp_text,
                candidate_year
            )

            if candidate is not None:
                candidates.append(candidate)

        if not candidates:
            raise ValueError(
                "Unable to resolve final timestamp"
            )

        anchor = min(
            candidates,
            key=lambda candidate: abs(
                (candidate - modification_time).total_seconds()
            )
        )

        return cls(anchor)

    def resolve(self, timestamp_text):
        """
        Resolve independently against the fixed anchor.

        Never uses the preceding physical log line.
        """

        if timestamp_text[:1].isdigit():
            found = timestamp_for_year(timestamp_text, None)
            return None if found is None else found.timestamp()

        candidates = []

        for year in (
            self.anchor.year - 1,
            self.anchor.year,
            self.anchor.year + 1
        ):

            candidate = timestamp_for_year(
                timestamp_text,
                year
            )

            if candidate is not None:
                candidates.append(candidate)

        if not candidates:
            return None

        resolved = min(
            candidates,
            key=lambda candidate: abs(
                (candidate - self.anchor).total_seconds()
            )
        )

        return resolved.timestamp()


# ============================================================
# SSH MESSAGE PARSER
# ============================================================

def extract_ssh_event(message):
    """
    Extract:

        normalized IP
        username
        event type

    Returns:
        (ip, username, kind)

    The username is never interpreted as an IP address.
    """

    ssh_match = SSHD_RE.search(message)

    if not ssh_match:
        return None

    body = ssh_match.group(1)

    if FAILED_RE.match(body):
        kind = "failed"

    elif SUCCESS_RE.match(body):
        kind = "success"

    else:
        return None

    # Locate the source endpoint.
    source_matches = list(
        SOURCE_RE.finditer(body)
    )

    if not source_matches:
        return None

    source_match = source_matches[-1]

    raw_ip = source_match.group(1).strip("[],:;")

    try:

        ip = str(
            ipaddress.ip_address(raw_ip)
        )

    except ValueError:
        return None

    # Username comes only from the text preceding the source.
    prefix = body[:source_match.start()]

    username_match = USERNAME_PREFIX_RE.match(prefix)

    username = None

    if username_match:

        username = prefix[
            username_match.end():
        ].strip()

        if username.startswith("invalid user "):

            username = username[
                len("invalid user "):
            ]

        username = username or None

    return ip, username, kind


# ============================================================
# SQLITE DATABASE
# ============================================================

def create_database(path):

    db = sqlite3.connect(path)

    db.execute(
        f"PRAGMA cache_size=-{SQLITE_CACHE_KB}"
    )

    db.execute("PRAGMA mmap_size=0")
    db.execute("PRAGMA temp_store=FILE")
    db.execute("PRAGMA journal_mode=OFF")
    db.execute("PRAGMA synchronous=OFF")

    db.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            ip TEXT NOT NULL,
            ts REAL NOT NULL,
            username TEXT,
            kind TEXT NOT NULL,
            count INTEGER NOT NULL
        );

        CREATE INDEX idx_events_ip_time
        ON events(ip, ts);

        CREATE INDEX idx_events_kind_time
        ON events(kind, ts);

        CREATE TABLE findings (
            ip TEXT PRIMARY KEY,
            brute_force INTEGER NOT NULL DEFAULT 0,
            compromised INTEGER NOT NULL DEFAULT 0,
            password_spray INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE bursts (
            ip TEXT NOT NULL,
            ts REAL NOT NULL,
            PRIMARY KEY(ip, ts)
        );

        CREATE TABLE active_usernames (
            username TEXT PRIMARY KEY,
            last_seen REAL NOT NULL
        );
    """)

    return db


# ============================================================
# MAIN ANALYZER
# ============================================================

class SSHAnalyzer:

    def __init__(self, db_path):

        self.db = create_database(db_path)

        self.total_lines = 0
        self.processed_events = 0
        self.malformed_lines = 0

        self.previous_event = None

        self.resolver = None

    def close(self):
        self.db.close()

    # --------------------------------------------------------
    # INSERT EVENT
    # --------------------------------------------------------

    def insert_event(
        self,
        ip,
        username,
        timestamp,
        kind,
        count=1
    ):

        if count <= 0 or count > MAX_REPEAT_COUNT:

            self.malformed_lines += 1

            return

        self.db.execute(
            "INSERT OR IGNORE INTO findings(ip) VALUES (?)",
            (ip,)
        )

        self.db.execute(
            """
            INSERT INTO events(
                ip,
                ts,
                username,
                kind,
                count
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                ip,
                timestamp,
                username,
                kind,
                count
            )
        )

        self.processed_events += count

    # --------------------------------------------------------
    # PROCESS ONE LOG LINE
    # --------------------------------------------------------

    def process_line(self, line):

        self.total_lines += 1

        timestamp_text, remainder = parse_syslog_timestamp(
            line
        )

        if timestamp_text is None:

            self.malformed_lines += 1

            self.previous_event = None

            return

        timestamp = self.resolver.resolve(
            timestamp_text
        )

        if timestamp is None:

            self.malformed_lines += 1

            self.previous_event = None

            return

        wrapped = RSYSLOG_REPEAT_RE.match(remainder)

        if wrapped:
            host = remainder.split()[0]
            parsed = extract_ssh_event(f"{host} sshd: {wrapped.group(2)}")
            count = int(wrapped.group(1))
            self.previous_event = None

            if parsed is not None:
                ip, username, kind = parsed
                self.insert_event(ip, username, timestamp, kind, count)

            return

        # Handle repeated syslog messages.
        repeat = REPEAT_RE.search(remainder)

        if repeat:

            if self.previous_event is None:

                self.malformed_lines += 1

                return

            try:

                count = int(repeat.group(1))

                if not 1 <= count <= MAX_REPEAT_COUNT:
                    raise ValueError

            except ValueError:

                self.malformed_lines += 1

                self.previous_event = None

                return

            ip, username, kind = self.previous_event

            self.insert_event(
                ip,
                username,
                timestamp,
                kind,
                count
            )

            return

        self.previous_event = None

        parsed = extract_ssh_event(remainder)

        if parsed is None:
            return

        ip, username, kind = parsed

        self.previous_event = (
            ip,
            username,
            kind
        )

        self.insert_event(
            ip,
            username,
            timestamp,
            kind
        )

    # --------------------------------------------------------
    # INGEST LOG
    # --------------------------------------------------------

    def ingest(
        self,
        path,
        mtime=None,
        year=None
    ):

        self.resolver = TimestampResolver.from_file(
            path,
            mtime=mtime,
            year=year
        )

        with open(
            path,
            "r",
            encoding="utf-8",
            errors="replace"
        ) as logfile:

            for line in logfile:

                self.process_line(line)

                if self.total_lines % 10000 == 0:

                    self.db.commit()

        self.db.commit()

    # --------------------------------------------------------
    # BRUTE FORCE DETECTION
    # --------------------------------------------------------

    def detect_brute_force(self):

        self.db.execute("""
            INSERT OR IGNORE INTO bursts(ip, ts)

            SELECT ip, ts

            FROM (

                SELECT
                    ip,
                    ts,

                    SUM(count) OVER (
                        PARTITION BY ip
                        ORDER BY ts

                        RANGE BETWEEN 60 PRECEDING
                        AND CURRENT ROW

                    ) AS attempts

                FROM events

                WHERE kind='failed'

            )

            WHERE attempts >= ?
        """, (BRUTE_THRESHOLD,))

        self.db.execute("""
            UPDATE findings

            SET brute_force=1

            WHERE ip IN (
                SELECT DISTINCT ip
                FROM bursts
            )
        """)

        self.db.commit()

    # --------------------------------------------------------
    # PASSWORD SPRAYING DETECTION
    # --------------------------------------------------------

    def detect_password_spraying(self):

        cursor = self.db.execute("""
            SELECT
                ip,
                ts,
                username

            FROM events

            WHERE kind='failed'
              AND username IS NOT NULL

            ORDER BY ip, ts, id
        """)

        current_ip = None

        for ip, timestamp, username in cursor:

            if ip != current_ip:

                self.db.execute(
                    "DELETE FROM active_usernames"
                )

                current_ip = ip

            self.db.execute("""
                INSERT INTO active_usernames(
                    username,
                    last_seen
                )

                VALUES (?, ?)

                ON CONFLICT(username)

                DO UPDATE SET
                    last_seen=excluded.last_seen

            """, (
                username,
                timestamp
            ))

            # Remove usernames outside the 30-minute window.
            self.db.execute("""
                DELETE FROM active_usernames

                WHERE last_seen < ?
            """, (
                timestamp - SPRAY_WINDOW,
            ))

            distinct_users = self.db.execute(
                "SELECT COUNT(*) FROM active_usernames"
            ).fetchone()[0]

            if distinct_users >= SPRAY_THRESHOLD:

                self.db.execute("""
                    UPDATE findings

                    SET password_spray=1

                    WHERE ip=?
                """, (ip,))

        self.db.execute(
            "DELETE FROM active_usernames"
        )

        self.db.commit()

    # --------------------------------------------------------
    # COMPROMISED DETECTION
    # --------------------------------------------------------

    def detect_compromised(self):

        self.db.execute("""
            UPDATE findings

            SET compromised=1

            WHERE EXISTS (

                SELECT 1

                FROM bursts b

                JOIN events s
                  ON s.ip=b.ip

                WHERE b.ip=findings.ip

                  AND s.kind='success'

                  AND s.ts >= b.ts

                  AND s.ts <=
                      b.ts + ?

            )
        """, (
            COMPROMISE_WINDOW,
        ))

        self.db.commit()

    # --------------------------------------------------------
    # COMPLETE ANALYSIS
    # --------------------------------------------------------

    def analyze(
        self,
        path,
        mtime=None,
        year=None
    ):

        self.ingest(
            path,
            mtime=mtime,
            year=year
        )

        self.detect_brute_force()

        self.detect_password_spraying()

        self.detect_compromised()

        return self.summary()

    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    def summary(self):

        flagged = self.db.execute("""
            SELECT COUNT(*)

            FROM findings

            WHERE brute_force=1
               OR compromised=1
               OR password_spray=1
        """).fetchone()[0]

        return {
            "total_lines": self.total_lines,
            "processed_events": self.processed_events,
            "malformed_lines": self.malformed_lines,
            "flagged_ips": flagged
        }

    # --------------------------------------------------------
    # STREAMING FINDINGS
    # --------------------------------------------------------

    def iter_findings(self):

        cursor = self.db.execute("""
            SELECT
                f.ip,
                f.brute_force,
                f.compromised,
                f.password_spray,

                (
                    SELECT COALESCE(SUM(e.count), 0)

                    FROM events e

                    WHERE e.ip=f.ip
                      AND e.kind='failed'

                ),

                (
                    SELECT COALESCE(SUM(e.count), 0)

                    FROM events e

                    WHERE e.ip=f.ip
                      AND e.kind='success'

                )

            FROM findings f

            WHERE f.brute_force=1
               OR f.compromised=1
               OR f.password_spray=1

            ORDER BY f.ip
        """)

        for row in cursor:

            (
                ip,
                brute,
                compromised,
                spray,
                failed,
                successful
            ) = row

            flags = []

            if brute:
                flags.append("BRUTE_FORCE")

            if spray:
                flags.append("PASSWORD_SPRAY")

            if compromised:
                flags.append("COMPROMISED")

            yield {
                "ip": ip,
                "flags": flags,
                "failed_attempts": failed,
                "successful_attempts": successful
            }

    # --------------------------------------------------------
    # STREAMING JSON REPORT
    # --------------------------------------------------------

    def write_json(self, path):

        with open(
            path,
            "w",
            encoding="utf-8"
        ) as output:

            output.write('{"summary":')

            json.dump(
                self.summary(),
                output
            )

            output.write(',"findings":[')

            first = True

            for finding in self.iter_findings():

                if not first:
                    output.write(",")

                json.dump(
                    finding,
                    output
                )

                first = False

            output.write("]}")


# ============================================================
# GENERATOR, CLI, TESTS
# ============================================================

def log_line(seconds, body, proc="sshd", start=dt.datetime(2026, 12, 1)):
    stamp = (start + dt.timedelta(seconds=seconds)).strftime("%b %d %H:%M:%S")
    return f"{stamp} host {proc}[1]: {body}\n"


def fail(user="root", ip="192.0.2.1"):
    return f"Failed password for {user} from {ip} port 22 ssh2"


def ok(ip="192.0.2.1"):
    return f"Accepted password for root from {ip} port 22 ssh2"


def generate_log(path, count):
    rng = random.Random(1)
    with open(path, "w", encoding="utf-8") as out:
        for i in range(count):
            ip = f"198.51.100.{rng.randint(1, 200)}"
            out.write(log_line(i, fail(f"user{rng.randint(1, 30)}", ip)))


def run(text, year=2026):
    with tempfile.TemporaryDirectory() as folder:
        log = os.path.join(folder, "auth.log")
        with open(log, "w", encoding="utf-8") as out:
            out.write(text)
        analyzer = SSHAnalyzer(os.path.join(folder, "db"))
        try:
            summary = analyzer.analyze(log, year=year)
            found = {f["ip"]: f for f in analyzer.iter_findings()}
            return summary, found
        finally:
            analyzer.close()


class Tests(unittest.TestCase):

    def flags(self, text, ip="192.0.2.1", **kw):
        return run(text, **kw)[1].get(ip, {}).get("flags", [])

    def test_01_brute(self):
        text = "".join(log_line(i * 15, fail()) for i in range(5))
        self.assertIn("BRUTE_FORCE", self.flags(text))

    def test_02_outside_window(self):
        text = "".join(log_line(i * 16, fail()) for i in range(5))
        self.assertEqual(self.flags(text), [])

    def test_03_compromised(self):
        text = "".join(log_line(i, fail()) for i in range(5)) + log_line(604, ok())
        self.assertIn("COMPROMISED", self.flags(text))

    def test_04_late_success(self):
        text = "".join(log_line(i, fail()) for i in range(5)) + log_line(605, ok())
        self.assertNotIn("COMPROMISED", self.flags(text))

    def test_05_spray(self):
        text = "".join(log_line(i * 200, fail(f"u{i}")) for i in range(10))
        self.assertEqual(self.flags(text), ["PASSWORD_SPRAY"])

    def test_06_new_year(self):
        start = dt.datetime(2026, 12, 31, 23, 59, 58)
        text = "".join(log_line(i, fail(), start=start) for i in range(5))
        self.assertIn("BRUTE_FORCE", self.flags(text, year=2027))

    def test_07_ipv6(self):
        text = "".join(log_line(i, fail(ip="2001:db8::1")) for i in range(5))
        self.assertIn("BRUTE_FORCE", self.flags(text, ip="2001:db8::1"))

    def test_08_username_injection(self):
        user = "invalid user admin from 8.8.8.8 port 1"
        text = "".join(log_line(i, fail(user)) for i in range(5))
        self.assertEqual(list(run(text)[1]), ["192.0.2.1"])

    def test_09_last_message_repeated(self):
        text = log_line(0, fail()) + "Dec 01 00:00:01 host last message repeated 4 times\n"
        self.assertIn("BRUTE_FORCE", self.flags(text))

    def test_10_rsyslog_repeat(self):
        text = log_line(0, "message repeated 5 times: [ " + fail() + "]")
        self.assertIn("BRUTE_FORCE", self.flags(text))

    def test_11_sshd_session(self):
        text = "".join(log_line(i, fail(), "sshd-session") for i in range(5))
        self.assertIn("BRUTE_FORCE", self.flags(text))

    def test_12_iso_time(self):
        text = "".join(
            f"2026-12-17T10:00:0{i}.123+05:00 host sshd[1]: {fail()}\n"
            for i in range(5))
        self.assertIn("BRUTE_FORCE", self.flags(text))

    def test_13_malformed(self):
        summary, found = run("garbage\n\x00\nFeb 30 99:99:99 x\n")
        self.assertEqual(found, {})
        self.assertGreater(summary["malformed_lines"], 0)

    def test_14_fake_sshd_from_other_program(self):
        text = "".join(
            log_line(i, "sshd[1]: " + fail(ip="8.8.8.8"), "logger")
            for i in range(5))
        self.assertEqual(run(text)[1], {})


def main():
    parser = argparse.ArgumentParser(description="SSH auth.log analyzer")
    parser.add_argument("log", nargs="?")
    parser.add_argument("--json")
    parser.add_argument("--year", type=int)
    parser.add_argument("--generate")
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()

    if args.test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())

    if args.generate:
        generate_log(args.generate, args.count)
        return

    if not args.log:
        parser.error("log file required")

    with tempfile.TemporaryDirectory() as folder:
        analyzer = SSHAnalyzer(os.path.join(folder, "db"))
        try:
            summary = analyzer.analyze(args.log, year=args.year)
            print(f"{'IP':<40}{'FAILED':>8}{'OK':>6}  FLAGS")
            for f in analyzer.iter_findings():
                print(f"{f['ip']:<40}{f['failed_attempts']:>8}"
                      f"{f['successful_attempts']:>6}  {','.join(f['flags'])}")
            print(summary)
            if args.json:
                analyzer.write_json(args.json)
        finally:
            analyzer.close()


if __name__ == "__main__":
    main()
