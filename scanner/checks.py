import os
import subprocess
from dataclasses import dataclass


@dataclass
class CheckResult:
    name: str
    passed: bool
    severity: str
    message: str


def check_running_as_root() -> CheckResult:
    if os.geteuid() == 0:
        return CheckResult(
            name="Root User Check",
            passed=False,
            severity="HIGH",
            message="Scanner is running as root. Avoid running tools as root unless required.",
        )

    return CheckResult(
        name="Root User Check",
        passed=True,
        severity="LOW",
        message="Scanner is not running as root.",
    )


def check_ufw_status() -> CheckResult:
    try:
        result = subprocess.run(
            ["sudo", "ufw", "status"],
            capture_output=True,
            text=True,
            timeout=5,
        )

        output = result.stdout.lower()

        if "status: active" in output:
            return CheckResult(
                name="Firewall Check",
                passed=True,
                severity="LOW",
                message="UFW firewall is active.",
            )

        return CheckResult(
            name="Firewall Check",
            passed=False,
            severity="MEDIUM",
            message="UFW firewall is not active.",
        )

    except Exception as error:
        return CheckResult(
            name="Firewall Check",
            passed=False,
            severity="MEDIUM",
            message=f"Could not check UFW status: {error}",
        )


def check_world_writable_tmp() -> CheckResult:
    path = "/tmp"

    if not os.path.exists(path):
        return CheckResult(
            name="World Writable /tmp Check",
            passed=False,
            severity="LOW",
            message="/tmp does not exist.",
        )

    mode = os.stat(path).st_mode

    is_world_writable = bool(mode & 0o002)
    has_sticky_bit = bool(mode & 0o1000)

    if is_world_writable and has_sticky_bit:
        return CheckResult(
            name="World Writable /tmp Check",
            passed=True,
            severity="LOW",
            message="/tmp is world-writable and protected with sticky bit.",
        )

    return CheckResult(
        name="World Writable /tmp Check",
        passed=False,
        severity="HIGH",
        message="/tmp permissions are unsafe. It should be world-writable with sticky bit.",
    )

def read_ssh_config() -> str:
    ssh_config_path = "/etc/ssh/sshd_config"

    try:
        with open(ssh_config_path, "r") as file:
            return file.read().lower()
    except FileNotFoundError:
        return ""
    except PermissionError:
        return ""


def check_ssh_root_login() -> CheckResult:
    config = read_ssh_config()

    if not config:
        return CheckResult(
            name="SSH Root Login Check",
            passed=False,
            severity="MEDIUM",
            message="Could not read SSH server configuration.",
        )

    if "permitrootlogin no" in config:
        return CheckResult(
            name="SSH Root Login Check",
            passed=True,
            severity="LOW",
            message="SSH root login is disabled.",
        )

    return CheckResult(
        name="SSH Root Login Check",
        passed=False,
        severity="HIGH",
        message="SSH root login may be enabled. Set PermitRootLogin no.",
    )


def check_ssh_password_authentication() -> CheckResult:
    config = read_ssh_config()

    if not config:
        return CheckResult(
            name="SSH Password Authentication Check",
            passed=False,
            severity="MEDIUM",
            message="Could not read SSH server configuration.",
        )

    if "passwordauthentication no" in config:
        return CheckResult(
            name="SSH Password Authentication Check",
            passed=True,
            severity="LOW",
            message="SSH password authentication is disabled.",
        )

    return CheckResult(
        name="SSH Password Authentication Check",
        passed=False,
        severity="MEDIUM",
        message="SSH password authentication may be enabled. Prefer SSH keys.",
    )

def read_passwd_file() -> list[str]:
    try:
        with open("/etc/passwd", "r") as file:
            return file.readlines()
    except Exception:
        return []


def check_extra_uid_zero_users() -> CheckResult:
    lines = read_passwd_file()
    uid_zero_users = []

    for line in lines:
        parts = line.strip().split(":")
        if len(parts) >= 3 and parts[2] == "0":
            uid_zero_users.append(parts[0])

    extra_users = [user for user in uid_zero_users if user != "root"]

    if extra_users:
        return CheckResult(
            name="UID 0 User Check",
            passed=False,
            severity="HIGH",
            message=f"Extra UID 0 users found: {', '.join(extra_users)}",
        )

    return CheckResult(
        name="UID 0 User Check",
        passed=True,
        severity="LOW",
        message="No extra UID 0 users found.",
    )


def check_users_with_sudo_group() -> CheckResult:
    try:
        with open("/etc/group", "r") as file:
            groups = file.readlines()

        sudo_users = []

        for line in groups:
            if line.startswith("sudo:"):
                parts = line.strip().split(":")
                if len(parts) >= 4 and parts[3]:
                    sudo_users = parts[3].split(",")

        if sudo_users:
            return CheckResult(
                name="Sudo Users Check",
                passed=True,
                severity="LOW",
                message=f"Users with sudo access: {', '.join(sudo_users)}",
            )

        return CheckResult(
            name="Sudo Users Check",
            passed=True,
            severity="LOW",
            message="No extra sudo users found in sudo group.",
        )

    except Exception as error:
        return CheckResult(
            name="Sudo Users Check",
            passed=False,
            severity="MEDIUM",
            message=f"Could not check sudo users: {error}",
        )


def check_users_with_login_shells() -> CheckResult:
    lines = read_passwd_file()

    login_users = []

    for line in lines:
        parts = line.strip().split(":")
        if len(parts) >= 7:
            username = parts[0]
            shell = parts[6]

            if shell in ["/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh"]:
                login_users.append(username)

    if len(login_users) > 10:
        return CheckResult(
            name="Login Shell Users Check",
            passed=False,
            severity="MEDIUM",
            message=f"Many users have login shells: {', '.join(login_users)}",
        )

    return CheckResult(
        name="Login Shell Users Check",
        passed=True,
        severity="LOW",
        message=f"Users with login shells: {', '.join(login_users)}",
    )

def check_suid_binaries() -> CheckResult:
    try:
        result = subprocess.run(
            ["find", "/usr/bin", "/usr/sbin", "-perm", "-4000", "-type", "f"],
            capture_output=True,
            text=True,
            timeout=10,
        )

        suid_files = [
            line for line in result.stdout.strip().split("\n")
            if line
        ]

        if suid_files:
            return CheckResult(
                name="SUID Binary Check",
                passed=True,
                severity="LOW",
                message=f"Found {len(suid_files)} SUID binaries: {', '.join(suid_files[:5])}",
            )

        return CheckResult(
            name="SUID Binary Check",
            passed=True,
            severity="LOW",
            message="No SUID binaries found in common system paths.",
        )

    except Exception as error:
        return CheckResult(
            name="SUID Binary Check",
            passed=False,
            severity="MEDIUM",
            message=f"Could not scan SUID binaries: {error}",
        )


def check_world_writable_home_files() -> CheckResult:
    try:
        result = subprocess.run(
            ["find", "/home", "-type", "f", "-perm", "-0002"],
            capture_output=True,
            text=True,
            timeout=10,
        )

        files = [
            line for line in result.stdout.strip().split("\n")
            if line
        ]

        if files:
            return CheckResult(
                name="World Writable Home Files Check",
                passed=False,
                severity="HIGH",
                message=f"Found {len(files)} world-writable files in /home: {', '.join(files[:5])}",
            )

        return CheckResult(
            name="World Writable Home Files Check",
            passed=True,
            severity="LOW",
            message="No world-writable files found in /home.",
        )

    except Exception as error:
        return CheckResult(
            name="World Writable Home Files Check",
            passed=False,
            severity="MEDIUM",
            message=f"Could not scan /home for world-writable files: {error}",
        )

def run_all_checks() -> list[CheckResult]:
    return [
        check_running_as_root(),
        check_ufw_status(),
        check_world_writable_tmp(),
        check_ssh_root_login(),
        check_ssh_password_authentication(),
        check_extra_uid_zero_users(),
        check_users_with_sudo_group(),
        check_users_with_login_shells(),
        check_suid_binaries(),
        check_world_writable_home_files(),
    ]
