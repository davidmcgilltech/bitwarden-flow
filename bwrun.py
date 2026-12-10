"""Run a named local task with only its configured Bitwarden secrets."""

import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
from uuid import UUID

SECURITY = "/usr/bin/security"
BWS_LOCATIONS = ("/opt/homebrew/bin/bws", "/usr/local/bin/bws")
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
RESERVED = {
    "BWS_ACCESS_TOKEN", "HOME", "PATH", "IFS", "ENV", "BASH_ENV",
    "SHELLOPTS", "BASHOPTS", "ZDOTDIR",
}
RESERVED_PREFIXES = ("LD_", "DYLD_", "PYTHON", "NODE_", "BASH_FUNC_")


class LaunchError(Exception):
    """An error whose text is safe to display."""


def read_config(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise LaunchError("config must be a user-owned regular file, not writable by others")
            return json.load(file)
    except (OSError, UnicodeError, ValueError):
        raise LaunchError("cannot read task config") from None


def valid_text(value):
    return isinstance(value, str) and bool(value) and "\x00" not in value


def task_config(config, name):
    tasks = config.get("tasks") if isinstance(config, dict) else None
    if not isinstance(tasks, dict) or name not in tasks:
        raise LaunchError("unknown task")
    task = tasks[name]
    if not isinstance(task, dict):
        raise LaunchError("invalid task configuration")
    service = task.get("keychain_service")
    account = task.get("keychain_account")
    argv = task.get("argv")
    secrets = task.get("secrets")
    if not all(valid_text(value) for value in (service, account)):
        raise LaunchError("task needs a Keychain service and account")
    if (not isinstance(argv, list) or not argv or not all(valid_text(x) for x in argv)
            or not os.path.isabs(argv[0])):
        raise LaunchError("task needs a fixed command with an absolute executable path")
    if not isinstance(secrets, dict) or not secrets:
        raise LaunchError("task needs one or more named secret IDs")
    for key, sid in secrets.items():
        if (not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key) or key in RESERVED
                or key.startswith(RESERVED_PREFIXES)):
            raise LaunchError("task contains a disallowed environment variable name")
        if not isinstance(sid, str) or not re.fullmatch(
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", sid
        ):
            raise LaunchError("secret IDs must be UUIDs")
    return service, account, argv, secrets


def capture(argv, env, error):
    try:
        return subprocess.run(
            argv, env=env, check=True, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        raise LaunchError(error) from None


def secret_value(response, expected_id):
    try:
        data = json.loads(response)
        # Current bws returns one object for one ID. Also accept a one-item list.
        if isinstance(data, list) and len(data) == 1:
            data = data[0]
        if isinstance(data, dict) and UUID(str(data.get("id"))) == UUID(expected_id):
            value = data.get("value")
            if valid_text(value):
                return value
    except (UnicodeError, ValueError):
        pass
    raise LaunchError("Bitwarden returned an invalid secret response")


def launch(config, name, home, bws):
    service, account, argv, secrets = task_config(config, name)
    if not bws:
        raise LaunchError("bws was not found at a supported absolute path")
    if not (os.path.isfile(argv[0]) and os.access(argv[0], os.X_OK)):
        raise LaunchError("configured executable is not available")
    helper_env = {"PATH": SAFE_PATH, "HOME": str(home)}
    raw = capture(
        [SECURITY, "find-generic-password", "-s", service, "-a", account, "-w"],
        helper_env, "Keychain access failed or was not approved",
    )
    try:
        token = raw.decode("utf-8").removesuffix("\n")
    except UnicodeError:
        raise LaunchError("Keychain returned an invalid token") from None
    if not valid_text(token) or any(c.isspace() for c in token):
        raise LaunchError("Keychain returned an invalid token")

    child_env = {"PATH": SAFE_PATH}
    for key, sid in secrets.items():
        response = capture(
            [bws, "secret", "get", sid, "--output", "json"],
            {**helper_env, "BWS_ACCESS_TOKEN": token},
            "Bitwarden lookup failed; task was not started",
        )
        child_env[key] = secret_value(response, sid)
    try:
        os.execve(argv[0], argv, child_env)
    except (OSError, ValueError):
        raise LaunchError("configured executable could not start") from None


def main(argv):
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print("Usage: python3 bwrun.py <task>", file=sys.stderr)
        return 0 if len(argv) == 1 else 2
    try:
        home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        config = read_config(home / ".config" / "bw-flow" / "tasks.json")
        bws = next((path for path in BWS_LOCATIONS if os.path.isfile(path) and os.access(path, os.X_OK)), None)
        launch(config, argv[0], home, bws)
    except LaunchError as exc:
        print(f"bwrun: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
