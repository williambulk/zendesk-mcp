#!/usr/bin/env python3
"""Securely set or rotate ZENDESK_WEBHOOK_SIGNING_SECRET in .env (0600) and reload the HTTP LaunchAgent.

Handles both updating an existing ZENDESK_WEBHOOK_SIGNING_SECRET entry and appending
it if missing. Reads the secret via hidden prompt (or stdin) so it never appears in
command-line arguments or shell history.
"""
import argparse
import getpass
import os
import pathlib
import subprocess
import sys
import time
import urllib.request


def read_secret() -> str:
    if sys.stdin.isatty():
        secret = getpass.getpass("Paste Zendesk webhook signing secret: ").strip()
    else:
        secret = sys.stdin.readline().strip()
    if not secret:
        raise SystemExit("Error: Signing secret cannot be empty.")
    if any(ch in secret for ch in ("\r", "\n")):
        raise SystemExit("Error: Signing secret must be a single line.")
    return secret


def upsert_env_secret(env_path: pathlib.Path, secret: str, rotate: bool = False) -> str:
    """Update existing ZENDESK_WEBHOOK_SIGNING_SECRET or append it if absent. Atomic 0600 write."""
    key = "ZENDESK_WEBHOOK_SIGNING_SECRET"
    prefix = f"{key}="

    existing_lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    updated_lines = []
    found = False
    action = "appended"

    for line in existing_lines:
        stripped = line.strip()
        if stripped.startswith(prefix) and not found:
            found = True
            prev_val = stripped[len(prefix):].strip().strip('"').strip("'")
            if rotate and prev_val:
                prev_primary = prev_val.split(",")[0].strip()
                new_val = f"{secret},{prev_primary}" if prev_primary and prev_primary != secret else secret
                action = "rotated"
            else:
                new_val = secret
                action = "updated"
            updated_lines.append(f"{key}={new_val}")
        else:
            updated_lines.append(line)

    if not found:
        if updated_lines and updated_lines[-1].strip() != "":
            updated_lines.append("")
        updated_lines.append(f"{key}={secret}")
        action = "appended"

    env_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = env_path.with_name(f".{env_path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(updated_lines) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, env_path)
        os.chmod(env_path, 0o600)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    return action


def main() -> None:
    repo = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Securely store ZENDESK_WEBHOOK_SIGNING_SECRET in .env (0600) and reload the HTTP service."
    )
    parser.add_argument(
        "--env-file",
        type=pathlib.Path,
        default=repo / ".env",
        help="Path to .env file (default: repository .env)",
    )
    parser.add_argument(
        "--rotate",
        action="store_true",
        help="Keep the existing primary secret as secondary (new,old) for zero-downtime rotation.",
    )
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Update .env only without restarting the LaunchAgent.",
    )
    args = parser.parse_args()

    secret = read_secret()
    action = upsert_env_secret(args.env_file.resolve(), secret, rotate=args.rotate)
    print(f"ZENDESK_WEBHOOK_SIGNING_SECRET {action} in {args.env_file.resolve()} (mode 0600).")

    if args.no_reload:
        return

    if sys.platform == "darwin":
        installer = repo / "scripts" / "install-http-server.py"
        subprocess.run([sys.executable, str(installer)], check=True)
        time.sleep(1.0)
        try:
            with urllib.request.urlopen("http://127.0.0.1:3849/healthz", timeout=5) as resp:
                print(f"Local healthz ({resp.status}): {resp.read().decode('utf-8').strip()}")
        except Exception as exc:
            print(f"Warning: could not query local /healthz immediately: {exc}", file=sys.stderr)
    else:
        print("Restart your zendesk-mcp HTTP service to apply the updated secret.")


if __name__ == "__main__":
    main()
