import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from scanner.checks import CheckResult


def calculate_score(results: list[CheckResult]) -> int:
    score = 100

    for result in results:
        if not result.passed:
            if result.severity == "HIGH":
                score -= 25
            elif result.severity == "MEDIUM":
                score -= 15
            else:
                score -= 5

    return max(score, 0)


def print_report(results: list[CheckResult]) -> None:
    score = calculate_score(results)

    print("=" * 50)
    print("Linux Security Scanner Report")
    print("=" * 50)
    print(f"Security Score: {score}/100")
    print()

    for result in results:
        status = "PASS" if result.passed else "FAIL"
        print(f"[{status}] {result.name}")
        print(f"Severity: {result.severity}")
        print(f"Message: {result.message}")
        print("-" * 50)


def print_summary(results: list[CheckResult]) -> None:
    high = sum(1 for r in results if not r.passed and r.severity == "HIGH")
    medium = sum(1 for r in results if not r.passed and r.severity == "MEDIUM")
    low = sum(1 for r in results if not r.passed and r.severity == "LOW")

    print("\n" + "=" * 50)
    print("SUMMARY")
    print("=" * 50)
    print(f"HIGH:   {high}")
    print(f"MEDIUM: {medium}")
    print(f"LOW:    {low}")


def print_recommendations(results: list[CheckResult]) -> None:
    failed_results = [result for result in results if not result.passed]

    print("\nRECOMMENDATIONS")
    print("-" * 50)

    if not failed_results:
        print("No recommendations. All checks passed.")
        return

    for result in failed_results:
        print(f"- {result.message}")


def save_json_report(results: list[CheckResult]) -> Path:
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    score = calculate_score(results)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    report_data = {
        "timestamp": timestamp,
        "security_score": score,
        "checks": [asdict(result) for result in results],
    }

    report_path = reports_dir / f"security_report_{timestamp}.json"

    with open(report_path, "w") as file:
        json.dump(report_data, file, indent=4)

    return report_path
