from scanner.checks import CheckResult
from scanner.report import calculate_score


def test_score_with_all_passed():
    results = [
        CheckResult("Check 1", True, "LOW", "Passed"),
        CheckResult("Check 2", True, "MEDIUM", "Passed"),
    ]

    assert calculate_score(results) == 100


def test_score_with_high_failure():
    results = [
        CheckResult("Root Check", False, "HIGH", "Failed"),
    ]

    assert calculate_score(results) == 75


def test_score_does_not_go_below_zero():
    results = [
        CheckResult("Check 1", False, "HIGH", "Failed"),
        CheckResult("Check 2", False, "HIGH", "Failed"),
        CheckResult("Check 3", False, "HIGH", "Failed"),
        CheckResult("Check 4", False, "HIGH", "Failed"),
        CheckResult("Check 5", False, "HIGH", "Failed"),
    ]

    assert calculate_score(results) == 0
