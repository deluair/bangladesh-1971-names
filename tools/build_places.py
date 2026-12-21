"""Turn a place list (CSV) into the files the forms and the server use.

Usage: python3 tools/build_places.py data/places.csv
Columns: district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code
Optional: lat,lon (decimal degrees; used only by tools/map.py)
"""
import csv
import json
import re
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "public" / "data" / "reckoning-1971"
NEEDED = "district_en district_bn upazila_en upazila_bn union_en union_bn village_en village_bn village_code".split()

if len(sys.argv) != 2:
    sys.exit(__doc__)
with open(sys.argv[1], encoding="utf-8-sig", newline="") as f:
    rows = [{k: (v or "").strip() for k, v in r.items() if k} for r in csv.DictReader(f)]
errors, codes = [], set()
for n, r in enumerate(rows, 2):
    missing = [c for c in NEEDED if not r.get(c)]
    if missing:
        errors.append(f"line {n}: missing {', '.join(missing)}")
    elif r["village_code"] in codes:
        errors.append(f"line {n}: village_code {r['village_code']} is used twice")
    codes.add(r.get("village_code"))
if errors or not rows:
    sys.exit("\n".join(errors[:20]) or "The place list is empty.")

tree, villages = {}, {}
for r in rows:
    slug = re.sub(r"[^a-z0-9]+", "-", r["district_en"].lower()).strip("-")
    d = tree.setdefault(slug, {"slug": slug, "district_en": r["district_en"], "district_bn": r["district_bn"], "u": {}})
    u = d["u"].setdefault(r["upazila_en"], {"upazila_en": r["upazila_en"], "upazila_bn": r["upazila_bn"], "n": {}})
    w = u["n"].setdefault(r["union_en"], {"union_en": r["union_en"], "union_bn": r["union_bn"], "settlement_count": 0})
    w["settlement_count"] += 1
    villages.setdefault(slug, []).append([r["village_code"], r["village_bn"], r["village_en"], r["union_en"], r["upazila_en"]])

districts = []
for d in tree.values():
    ups = []
    for u in d.pop("u").values():
        unions = list(u.pop("n").values())
        ups.append({**u, "union_count": len(unions), "settlement_count": sum(x["settlement_count"] for x in unions), "unions": unions})
    districts.append({**d, "upazila_count": len(ups), "union_count": sum(x["union_count"] for x in ups),
                      "settlement_count": sum(x["settlement_count"] for x in ups), "upazilas": ups})
totals = {"districts": len(districts), "upazilas": sum(d["upazila_count"] for d in districts),
          "unions_and_wards": sum(d["union_count"] for d in districts), "settlements": len(rows)}


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


write(OUT / "admin_hierarchy_4level.bn.json", {"totals": totals, "districts": districts})
for slug, items in villages.items():
    write(OUT / "villages-bn" / f"{slug}.json", {"columns": ["id", "name_bn", "name_en", "union_or_ward", "upazila"], "rows": items})
print(f"{totals['districts']} districts, {totals['upazilas']} upazilas, {totals['unions_and_wards']} unions, {totals['settlements']} villages")
