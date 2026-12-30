"""Entry point for the Sentinel network scanner application."""

from __future__ import annotations

import argparse
import sys

from colorama import Fore

from scanner import Scanner
from utils import colorize, ensure_directories, save_log, setup_logging


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser with validated arguments."""
    parser = argparse.ArgumentParser(description="Sentinel - Python network scanner")
    parser.add_argument("target", help="IP address or CIDR subnet to scan")
    parser.add_argument("--ports", default="1-1024", help="Port range to scan (e.g. 1-1024 or 22,80-85)")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket timeout in seconds")
    parser.add_argument("--threads", type=int, default=100, help="Number of scanner threads")
    parser.add_argument("--subnet", action="store_true", help="Treat target as a subnet")
    parser.add_argument("--json", action="store_true", help="Export results to JSON")
    parser.add_argument("--csv", action="store_true", help="Export results to CSV")
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    """Validate CLI arguments before starting the scan."""
    if args.timeout <= 0:
        raise ValueError("timeout must be greater than zero")
    if args.threads <= 0:
        raise ValueError("threads must be greater than zero")


def main() -> int:
    """Run the Sentinel CLI."""
    ensure_directories()
    logger = setup_logging()
    parser = build_parser()
    args = parser.parse_args()

    try:
        _validate_args(args)
    except ValueError as exc:
        logger.error("Invalid CLI arguments: %s", exc)
        print(colorize(f"Invalid input: {exc}", Fore.RED))
        return 2

    print(colorize("Starting Sentinel scan...", Fore.CYAN))

    try:
        scanner = Scanner(target=args.target, ports=args.ports, timeout=args.timeout, threads=args.threads, subnet=args.subnet)
        results = scanner.run()
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user")
        print(colorize("Scan interrupted by user.", Fore.RED))
        return 130
    except ValueError as exc:
        logger.exception("Invalid scan input: %s", exc)
        print(colorize(f"Invalid input: {exc}", Fore.RED))
        return 2
    except Exception as exc:  # pylint: disable=broad-except
        logger.exception("Scan failed: %s", exc)
        print(colorize(f"Scan failed: {exc}", Fore.RED))
        return 1

    if args.json:
        output_path = scanner.export_results(results, format_name="json")
        print(colorize(f"Results exported to {output_path}", Fore.GREEN))
    if args.csv:
        output_path = scanner.export_results(results, format_name="csv")
        print(colorize(f"Results exported to {output_path}", Fore.GREEN))

    return 0


if __name__ == "__main__":
    sys.exit(main())
