"""Write a GeoJSON map of approved reports: one point per village, with counts only.

  uv run --env-file .env python tools/map.py data/places.csv > map.geojson

Villages without lat/lon in the place list are left out and counted on stderr.
"""
import csv
import json
import os
import sqlite3
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
with open(sys.argv[1], encoding="utf-8-sig", newline="") as f:
    places = {r["village_code"]: r for r in csv.DictReader(f)}
db = (root / "backend" / os.environ["BDFACTS_1971_MULTILEVEL_DB_PATH"]).resolve()
rows = sqlite3.connect(f"file:{db}?mode=ro", uri=True).execute(
    "SELECT settlement_id, SUM(json_array_length(named_martyrs_json)) FROM multilevel_reports "
    "WHERE moderation_status = 'approved' AND settlement_id != '' GROUP BY settlement_id"
).fetchall()
features, skipped = [], 0
for code, names in rows:
    p = places.get(code, {})
    if not (p.get("lat") and p.get("lon")):
        skipped += 1
        continue
    features.append({"type": "Feature", "geometry": {"type": "Point", "coordinates": [float(p["lon"]), float(p["lat"])]},
                     "properties": {"village_code": code, "village_bn": p["village_bn"], "names": names}})
json.dump({"type": "FeatureCollection", "features": features}, sys.stdout, ensure_ascii=False)
print(f"{len(features)} villages mapped, {skipped} without coordinates", file=sys.stderr)
