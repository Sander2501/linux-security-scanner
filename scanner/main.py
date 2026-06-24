import argparse

from scanner.checks import run_all_checks
from scanner.report import (
    print_report,
    print_summary,
    print_recommendations,
    save_json_report,
)


def main():
    parser = argparse.ArgumentParser(description="Linux Security Scanner")
    parser.add_argument(
        "--no-json",
        action="store_true",
        help="Do not save a JSON report",
    )

    args = parser.parse_args()

    results = run_all_checks()

    print_report(results)
    print_summary(results)
    print_recommendations(results)

    if not args.no_json:
        report_path = save_json_report(results)
        print(f"\nJSON report saved to: {report_path}")


if __name__ == "__main__":
    main()
