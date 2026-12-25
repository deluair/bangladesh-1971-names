#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[1/5] Privacy, secret, path-leak, and hosted-workflow check..."
python3 - <<'PY'
import pathlib
import re
import subprocess
import sys

root = pathlib.Path.cwd()
files = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], text=True).splitlines()

# Patterns checked against tracked and new non-ignored files
leak_patterns = [
    ("hardcoded user path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")),
    ("personal gmail address", re.compile(r"[A-Za-z0-9._%+-]+@gmail\.com", re.IGNORECASE)),
    ("private key header", re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]
forbidden_files = [
    f for f in files
    if f == ".env" or f.endswith((".db", ".db-wal", ".db-shm", ".pem", ".key"))
]

errors = [f"forbidden file tracked or unignored: {f}" for f in forbidden_files]

# Check for billable automatic hosted GitHub Actions workflows
wf_dir = root / ".github" / "workflows"
if wf_dir.is_dir():
    for wf in sorted(wf_dir.glob("*.y*ml")):
        text = wf.read_text(encoding="utf-8", errors="replace")
        has_hosted = bool(re.search(r"runs-on:\s*(?:ubuntu|macos|windows)-", text))
        has_auto_trigger = bool(re.search(r"^\s*(?:push|pull_request|schedule|merge_group)\s*:", text, re.MULTILINE))
        if has_hosted and has_auto_trigger:
            errors.append(f"billable automatic hosted workflow detected: {wf.relative_to(root)}")

for rel in files:
    if rel in ("package-lock.json", "scripts/verify.sh"):
        continue
    path = root / rel
    if not path.is_file():
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for label, pat in leak_patterns:
        for match in pat.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            errors.append(f"{rel}:{line_no}: {label}: {match.group(0)}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print(f"Privacy & workflow guard OK ({len(files)} files checked, 0 hosted workflows).")
PY

echo "[2/5] Python lint (ruff)..."
uvx ruff check backend tools

echo "[3/5] Example places build & Python test suite..."
python3 tools/build_places.py data/places.example.csv
(
  cd backend
  uv run --with-requirements requirements.txt --with pytest --with httpx2 pytest tests -q
)

echo "[4/5] Frontend utility tests (node --test)..."
if [ ! -d node_modules ]; then
  echo "node_modules missing; run 'npm ci' first." >&2
  exit 1
fi
node --test tests/js/*.test.mjs

echo "[5/5] Frontend production build (Vite)..."
npm run build

echo "ALL CHECKS PASSED."
