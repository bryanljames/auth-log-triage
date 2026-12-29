import argparse
import csv
import json
import os
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

FAILED_SSH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "cyan": "\033[36m",
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
}


def enable_windows_vt_mode() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def style(text: str, *codes: str, enabled: bool) -> str:
    if not enabled or not codes:
        return text
    prefix = "".join(ANSI.get(c, "") for c in codes)
    return f"{prefix}{text}{ANSI['reset']}"


def parse_timestamp(ts_str: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")


def parse_auth_log(log_path: Path, year: int) -> list[dict]:
    events = []
    with log_path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for line_num, line in enumerate(fh, start=1):
            match = FAILED_SSH_RE.search(line.strip())
            if not match:
                continue
            events.append(
                {
                    "line": line_num,
                    "timestamp": parse_timestamp(match.group("ts"), year),
                    "user": match.group("user"),
                    "ip": match.group("ip"),
                }
            )
    return sorted(events, key=lambda e: e["timestamp"])


def detect_bursts(events: list[dict], threshold: int, window_minutes: int) -> list[dict]:
    window = timedelta(minutes=window_minutes)
    per_ip_times: dict[str, deque[datetime]] = defaultdict(deque)
    per_ip_users: dict[str, set[str]] = defaultdict(set)
    per_ip_total: dict[str, int] = defaultdict(int)
    per_ip_max_in_window: dict[str, int] = defaultdict(int)
    per_ip_first: dict[str, datetime] = {}
    per_ip_last: dict[str, datetime] = {}

    for ev in events:
        ip = ev["ip"]
        ts = ev["timestamp"]
        dq = per_ip_times[ip]
        dq.append(ts)
        while dq and (ts - dq[0]) > window:
            dq.popleft()

        per_ip_total[ip] += 1
        per_ip_users[ip].add(ev["user"])
        per_ip_max_in_window[ip] = max(per_ip_max_in_window[ip], len(dq))
        per_ip_first.setdefault(ip, ts)
        per_ip_last[ip] = ts

    findings = []
    for ip, total in per_ip_total.items():
        max_burst = per_ip_max_in_window[ip]
        findings.append(
            {
                "ip": ip,
                "total_failures": total,
                "max_in_window": max_burst,
                "window_minutes": window_minutes,
                "flagged": max_burst >= threshold,
                "targeted_users": sorted(per_ip_users[ip]),
                "first_seen": per_ip_first[ip].isoformat(sep=" "),
                "last_seen": per_ip_last[ip].isoformat(sep=" "),
            }
        )
    return sorted(findings, key=lambda f: (not f["flagged"], -f["max_in_window"], -f["total_failures"]))


def write_csv(findings: list[dict], out_path: Path) -> None:
    fieldnames = [
        "ip",
        "flagged",
        "total_failures",
        "max_in_window",
        "window_minutes",
        "targeted_users",
        "first_seen",
        "last_seen",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in findings:
            row_copy = dict(row)
            row_copy["targeted_users"] = ";".join(row["targeted_users"])
            writer.writerow(row_copy)


def write_json(findings: list[dict], out_path: Path) -> None:
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2)


def print_report(
    input_path: Path,
    events_count: int,
    findings: list[dict],
    threshold: int,
    window_minutes: int,
    color: bool,
) -> None:
    flagged_count = sum(1 for f in findings if f["flagged"])
    rule_label = f">= {threshold} failures in {window_minutes}m"

    print()
    print(style("AUTH LOG TRIAGE SUMMARY", "bold", "cyan", enabled=color))
    print(style("-" * 68, "dim", enabled=color))
    print(f"  {'Source File:':<18} {input_path}")
    print(f"  {'Failed SSH Logins:':<18} {events_count}")
    print(f"  {'Unique Source IPs:':<18} {len(findings)}")
    flagged_str = str(flagged_count)
    if flagged_count > 0:
        flagged_str = style(flagged_str, "bold", "red", enabled=color)
    print(f"  {f'Flagged ({rule_label}):':<28} {flagged_str}".replace("  Flagged", "  Flagged"))
    print()

    if not findings:
        print(style("  No failed SSH login events found.", "dim", enabled=color))
        print()
        return

    header = f"  {'STATUS':<9}  {'SOURCE IP':<15}  {'TOTAL':>5}  {'MAX_WIN':>7}  {'WINDOW':<6}  {'TARGETED USERS'}"
    print(style(header, "bold", enabled=color))
    print(style("  " + "-" * 66, "dim", enabled=color))

    for f in findings:
        users = ", ".join(f["targeted_users"])
        win_col = f"max_{f['window_minutes']}m"
        if f["flagged"]:
            badge = style(f"{'FLAGGED':<9}", "bold", "red", enabled=color)
            ip_col = style(f"{f['ip']:<15}", "bold", "yellow", enabled=color)
        else:
            badge = style(f"{'OK':<9}", "green", enabled=color)
            ip_col = f"{f['ip']:<15}"

        print(
            f"  {badge}  {ip_col}  {f['total_failures']:>5}  "
            f"{f['max_in_window']:>7}  {win_col:<6}  {users}"
        )
    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse SSH/syslog auth logs and flag brute-force login bursts."
    )
    parser.add_argument("--input", required=True, type=Path, help="Path to auth log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts threshold (default: 5)")
    parser.add_argument("--window-minutes", type=int, default=5, help="Sliding window in minutes (default: 5)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Year for syslog timestamps")
    parser.add_argument("--output-csv", type=Path, help="Optional path to export CSV report")
    parser.add_argument("--output-json", type=Path, help="Optional path to export JSON report")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output")
    args = parser.parse_args()

    use_color = (not args.no_color) and sys.stdout.isatty()
    if use_color:
        enable_windows_vt_mode()

    events = parse_auth_log(args.input, args.year)
    findings = detect_bursts(events, args.threshold, args.window_minutes)

    print_report(args.input, len(events), findings, args.threshold, args.window_minutes, use_color)

    if args.output_csv:
        write_csv(findings, args.output_csv)
        print(f"  {style('CSV', 'cyan', enabled=use_color)}  -> {args.output_csv}")
    if args.output_json:
        write_json(findings, args.output_json)
        print(f"  {style('JSON', 'cyan', enabled=use_color)} -> {args.output_json}")
    if args.output_csv or args.output_json:
        print()


if __name__ == "__main__":
    main()
