"""Write a GeoJSON map of approved reports: one point per village, with counts only.

  uv run --env-file .env python tools/map.py data/places.csv > map.geojson

Villages without lat/lon in the place list are left out and counted on stderr.
"""

import csv
import json
import math
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _parse_coord(lat_raw: str, lon_raw: str) -> tuple[float, float] | None:
    if not (lat_raw and lon_raw):
        return None
    try:
        lat, lon = float(lat_raw), float(lon_raw)
    except ValueError:
        return None
    if not (math.isfinite(lat) and math.isfinite(lon)) or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return lon, lat


def export_geojson(csv_path: str | Path, db_path: str | Path) -> tuple[dict, int]:
    with open(csv_path, encoding="utf-8-sig", newline="") as f:
        places = {
            (r.get("village_code") or "").strip(): {k.strip(): (v or "").strip() for k, v in r.items() if k}
            for r in csv.DictReader(f)
            if (r.get("village_code") or "").strip()
        }
    resolved_db = Path(db_path).resolve()
    if not resolved_db.is_file():
        raise FileNotFoundError(f"Database not found: {resolved_db}")

    with closing(sqlite3.connect(f"file:{resolved_db}?mode=ro", uri=True)) as conn:
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'multilevel_reports'"
        ).fetchone()
        rows = (
            conn.execute(
                "SELECT settlement_id, "
                "COALESCE(SUM(CASE WHEN json_valid(named_martyrs_json) "
                "AND json_type(named_martyrs_json) = 'array' "
                "THEN json_array_length(named_martyrs_json) ELSE 0 END), 0) "
                "FROM multilevel_reports "
                "WHERE moderation_status = 'approved' "
                "AND COALESCE(verdict_tier, '') != 'TIER_5_FLAGGED_REJECTED' "
                "AND settlement_id != '' "
                "GROUP BY settlement_id ORDER BY settlement_id"
            ).fetchall()
            if has_table
            else []
        )

    features, skipped = [], 0
    for code, names in rows:
        p = places.get(code, {})
        coords = _parse_coord(p.get("lat", ""), p.get("lon", ""))
        if coords is None:
            skipped += 1
            continue
        features.append({
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [coords[0], coords[1]]},
            "properties": {"village_code": code, "village_bn": p.get("village_bn", ""), "names": int(names or 0)},
        })
    return {"type": "FeatureCollection", "features": features}, skipped


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.exit(__doc__)
    raw_db = (os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or "").strip()
    if not raw_db:
        sys.exit("Set BDFACTS_1971_MULTILEVEL_DB_PATH (e.g. via uv run --env-file .env).")
    db = (ROOT / "backend" / raw_db).resolve()
    try:
        fc, skipped = export_geojson(args[0], db)
    except (OSError, sqlite3.Error) as exc:
        sys.exit(str(exc))
    json.dump(fc, sys.stdout, ensure_ascii=False)
    print(f"{len(fc['features'])} villages mapped, {skipped} without coordinates", file=sys.stderr)


if __name__ == "__main__":
    main()
