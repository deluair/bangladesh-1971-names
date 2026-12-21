"""Editor's desk in the terminal. The server must be running.

  python3 tools/review.py                      list what is waiting
  python3 tools/review.py approve MLR-... --by "Your name" --note "why"
  python3 tools/review.py reject  MLR-... --by "Your name" --note "why"
"""
import argparse
import difflib
import json
import os
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path



def show(*parts):
    """Print a submitter's text on one line, without codes that could control the terminal."""
    print(*("".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in str(p)
                    if unicodedata.category(c) != "Cf" or c in "\u200c\u200d") for p in parts))


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("action", nargs="?", default="list", choices=["list", "approve", "reject", "suppress"])
ap.add_argument("record", nargs="?")
ap.add_argument("--by", default="")
ap.add_argument("--note", default="")
ap.add_argument("--family-agreed", action="store_true", help="approve a record its family had withdrawn")
ap.add_argument("--server", default="http://127.0.0.1:8000")
a = ap.parse_args()

token = os.getenv("BDFACTS_1971_ADMIN_TOKEN", "")
env = Path(__file__).resolve().parents[1] / ".env"
if not token and env.is_file():
    for line in env.read_text(encoding="utf-8").splitlines():
        if line.startswith("BDFACTS_1971_ADMIN_TOKEN="):
            token = line.split("=", 1)[1].strip()


def call(path, body=None):
    req = urllib.request.Request(f"{a.server}/api/1971-roster{path}", data=json.dumps(body).encode() if body else None,
                                 headers={"x-admin-token": token, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Server refused ({e.code}): {e.read().decode()[:300]!r}")


def key(name):
    return "".join(c for c in unicodedata.normalize("NFC", name) if c.isalnum() or unicodedata.category(c).startswith("M"))


if a.action == "list":
    items, appeals = [], []
    while True:
        page = call(f"/admin/queue?limit=200&offset={len(items)}")
        appeals = page["open_appeals"]
        items += page["items"]
        if len(page["items"]) < 200:
            break
    for ap_ in appeals:
        show("APPEAL FROM A FAMILY:", ap_["record_id"], "|", ap_["reason_text"])
    seen = []
    for it in items:
        rid = it["record_id"]
        place = " > ".join(x for x in (it.get("district_slug"), it.get("upazila"), it.get("union_or_ward"), it.get("settlement_name_bn")) if x)
        print()
        show(rid, f"[{place}]")
        for m in it.get("named_martyrs") or []:
            show("  name:", m.get("name"), "| father/husband:", m.get("father_or_husband_name") or "-", "| age:", m.get("age_1971") or "-")
            for district, name, other in seen:
                if district == it.get("district_slug") and other != rid and difflib.SequenceMatcher(None, name, key(m["name"])).ratio() >= 0.85:
                    show("  ! similar name in the same district:", other)
            seen.append((it.get("district_slug"), key(m["name"]), rid))
        if (it.get("named_martyrs_count") or 0) > len(it.get("named_martyrs") or []):
            show("  ! claims", it["named_martyrs_count"], "names but gives", len(it.get("named_martyrs") or []))
        show("  killed:", it.get("estimated_killed") if it.get("estimated_killed") is not None else "-", "| date:", it.get("incident_date") or "-")
        show("  story:", it.get("narrative_bn") or "-")
        show("  source:", it.get("citation_bn") or "-", *(it.get("source_urls") or []))
    print(f"\n{len(items)} waiting, {len(appeals)} appeals. A similar name is only a hint: check father's name and village.")
else:
    if not a.record or not a.by or not a.note:
        ap.error("give the record number, --by and --note")
    r = call("/admin/adjudicate", {"record_id": a.record, "action": a.action, "reviewer": a.by, "note": a.note,
                                    "override_withdrawal": a.family_agreed})
    show(r["record_id"], "->", r["moderation_status"])
