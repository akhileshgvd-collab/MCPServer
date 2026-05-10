"""
Replay tool – feeds mock_incident.log to the collector webhook line by line.

Usage:
    python replay.py [--log data/mock_incident.log] [--url http://localhost:8001] [--delay 0.05]

The delay between lines simulates real-time syslog ingestion.
"""

import argparse
import sys
import time

import httpx

DEFAULT_LOG = "data/mock_incident.log"
DEFAULT_URL = "http://localhost:8001"
DEFAULT_DELAY = 0.05  # seconds between lines


def replay(log_path: str, base_url: str, delay: float) -> int:
    endpoint = f"{base_url.rstrip('/')}/ingest"
    errors = 0
    sent = 0

    with open(log_path) as f:
        lines = [line.rstrip("\n") for line in f if line.strip()]

    total = len(lines)
    print(f"Replaying {total} log lines to {endpoint} (delay={delay}s)")

    with httpx.Client(timeout=10.0) as client:
        for i, log_line in enumerate(lines, start=1):
            try:
                resp = client.post(
                    endpoint,
                    json={"log_line": log_line, "source": "replay"},
                )
                resp.raise_for_status()
                sent += 1
                if i % 10 == 0 or i == total:
                    pct = int(i / total * 40)
                    bar = "#" * pct + "-" * (40 - pct)
                    print(f"\r[{bar}] {i}/{total}", end="", flush=True)
            except Exception as exc:
                errors += 1
                print(f"\n[ERROR] line {i}: {exc}", file=sys.stderr)
            if delay > 0:
                time.sleep(delay)

    print(f"\nDone. Sent {sent}/{total} lines, {errors} error(s).")
    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay BGP syslog fixture to collector")
    parser.add_argument("--log", default=DEFAULT_LOG)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY)
    args = parser.parse_args()
    sys.exit(1 if replay(args.log, args.url, args.delay) else 0)


if __name__ == "__main__":
    main()
