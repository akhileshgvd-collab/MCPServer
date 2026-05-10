"""
Replay tool – feeds mock_incident.log to the collector webhook line by line.

Usage:
    python replay.py [--log data/mock_incident.log] [--url http://localhost:8000] [--delay 0.05]

The delay between lines simulates real-time syslog ingestion.
"""

import argparse
import sys
import time

import httpx

DEFAULT_LOG = "data/mock_incident.log"
DEFAULT_URL = "http://localhost:8000"
DEFAULT_DELAY = 0.05  # seconds between lines


def replay(log_path: str, base_url: str, delay: float) -> int:
    webhook = f"{base_url.rstrip('/')}/webhook"
    errors = 0
    sent = 0

    with open(log_path) as f:
        lines = [l.rstrip("\n") for l in f if l.strip()]

    total = len(lines)
    print(f"Replaying {total} log lines to {webhook} (delay={delay}s)")

    with httpx.Client(timeout=10.0) as client:
        for i, raw in enumerate(lines, start=1):
            try:
                resp = client.post(webhook, json={"raw": raw, "source": "replay"})
                resp.raise_for_status()
                sent += 1
                # Progress bar every 10 lines or on the last one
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
    parser = argparse.ArgumentParser(description="Replay BGP syslog fixture to collector webhook")
    parser.add_argument("--log", default=DEFAULT_LOG, help="Path to syslog fixture file")
    parser.add_argument("--url", default=DEFAULT_URL, help="Collector base URL")
    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY,
        help="Seconds to wait between lines (0 = as fast as possible)",
    )
    args = parser.parse_args()

    errors = replay(args.log, args.url, args.delay)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
