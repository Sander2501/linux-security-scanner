# Linux Security Scanner

A Python-based Linux security auditing tool that performs system security checks and generates detailed reports.

## Features

### System Security Checks

* Root user detection
* UFW firewall status auditing
* SSH root login auditing
* SSH password authentication auditing
* UID 0 account detection
* Sudo user enumeration
* Login shell auditing

### File Permission Auditing

* World-writable `/tmp` validation
* World-writable files in `/home`
* SUID binary detection

### Reporting

* Security score calculation
* Severity-based findings
* Recommendations
* JSON report export
* Terminal summary output

### Testing

* Automated unit tests with Pytest

---

## Example Output

```text
==================================================
Linux Security Scanner Report
==================================================
Security Score: 45/100

[PASS] Root User Check
Severity: LOW
Message: Scanner is not running as root.

[FAIL] Firewall Check
Severity: MEDIUM
Message: UFW firewall is not active.

[FAIL] SSH Root Login Check
Severity: HIGH
Message: SSH root login may be enabled. Set PermitRootLogin no.
```

---

## Project Structure

```text
linux-security-scanner/
├── scanner/
│   ├── __init__.py
│   ├── main.py
│   ├── checks.py
│   └── report.py
├── tests/
│   └── test_checks.py
├── reports/
├── requirements.txt
├── pytest.ini
├── .gitignore
└── README.md
```

---

## Installation

Clone the repository:

```bash
git clone https://github.com/Sander2501/linux-security-scanner.git
cd linux-security-scanner
```

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Usage

Run the scanner:

```bash
python3 -m scanner.main
```

Run without generating a JSON report:

```bash
python3 -m scanner.main --no-json
```

---

## Running Tests

```bash
pytest
```

---

## Example Security Checks

| Check                             | Description                               |
| --------------------------------- | ----------------------------------------- |
| Root User Check                   | Detects execution as root                 |
| Firewall Check                    | Verifies UFW status                       |
| SSH Root Login Check              | Detects insecure SSH root login           |
| SSH Password Authentication Check | Detects password-based SSH authentication |
| UID 0 User Check                  | Finds additional root-equivalent accounts |
| Sudo Users Check                  | Lists sudo-capable users                  |
| Login Shell Users Check           | Audits interactive user accounts          |
| SUID Binary Check                 | Finds SUID executables                    |
| World Writable Home Files Check   | Detects dangerous writable files          |

---

## Future Improvements

* HTML report generation
* CIS benchmark checks
* Password policy auditing
* Service hardening checks
* Docker container auditing
* Vulnerability scanning
* Web dashboard

---

## Technologies Used

* Python
* Linux
* Pytest
* JSON
* CLI Development
* Security Auditing
