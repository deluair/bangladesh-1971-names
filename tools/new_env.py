"""Create .env with fresh private keys. Refuses to overwrite an existing one."""
import os
import secrets
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    sys.exit(".env already exists; left unchanged.")
text = (root / ".env.example").read_text(encoding="utf-8")
lines = [f"{l}{secrets.token_hex(32)}" if l.endswith("=") and not l.startswith("#") else l for l in text.splitlines()]
fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("Wrote .env. Set RECKONING_1971_DESK_EMAIL in it before going live.")
