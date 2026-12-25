"""Create .env with fresh private keys. Refuses to overwrite an existing one."""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def create_env(root: Path = ROOT) -> Path:
    target = root / ".env"
    if target.exists():
        raise FileExistsError(".env already exists; left unchanged.")
    text = (root / ".env.example").read_text(encoding="utf-8")
    lines = [
        f"{line}{secrets.token_hex(32)}" if line.endswith("=") and not line.startswith("#") else line
        for line in text.splitlines()
    ]
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return target


def main() -> None:
    try:
        create_env()
    except FileExistsError as exc:
        sys.exit(str(exc))
    print("Wrote .env. Set RECKONING_1971_DESK_EMAIL in it before going live.")


if __name__ == "__main__":
    main()
