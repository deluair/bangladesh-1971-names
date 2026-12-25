"""Turn a place list (CSV) into the files the forms and the server use.

Usage: python3 tools/build_places.py data/places.csv
Columns: district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code
Optional: lat,lon (decimal degrees; used only by tools/map.py)
"""

from __future__ import annotations

import csv
import json
import math
import re
import sys
import unicodedata
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "public" / "data" / "reckoning-1971"
NEEDED = [
    "district_en",
    "district_bn",
    "upazila_en",
    "upazila_bn",
    "union_en",
    "union_bn",
    "village_en",
    "village_bn",
    "village_code",
]
VILLAGE_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def _validate_coords(line_no: int, lat_raw: str, lon_raw: str) -> str | None:
    if not lat_raw and not lon_raw:
        return None
    if bool(lat_raw) != bool(lon_raw):
        return f"line {line_no}: provide both lat and lon, or leave both blank"
    try:
        lat, lon = float(lat_raw), float(lon_raw)
    except ValueError:
        return f"line {line_no}: lat/lon must be decimal numbers"
    if not (math.isfinite(lat) and math.isfinite(lon)) or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return f"line {line_no}: lat/lon out of range ({lat}, {lon})"
    return None


def build_places(csv_path: str | Path, out_dir: Path = OUT) -> dict[str, int]:
    with open(csv_path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        headers = {h.strip() for h in (reader.fieldnames or []) if h}
        missing_headers = [c for c in NEEDED if c not in headers]
        if missing_headers:
            raise ValueError(f"Missing required CSV columns: {', '.join(missing_headers)}")
        rows = [
            (n, cleaned)
            for n, r in enumerate(reader, 2)
            if any(
                (cleaned := {k.strip(): unicodedata.normalize("NFC", (v or "").strip()) for k, v in r.items() if k}).values()
            )
        ]

    errors, codes = [], set()
    for n, r in rows:
        missing = [c for c in NEEDED if not r.get(c)]
        if missing:
            errors.append(f"line {n}: missing {', '.join(missing)}")
            continue
        code = r["village_code"]
        if not VILLAGE_CODE_RE.match(code):
            errors.append(f"line {n}: invalid village_code {code!r} (use 4-80 letters, digits, '-' or '_')")
        elif code in codes:
            errors.append(f"line {n}: village_code {code} is used twice")
        codes.add(code)
        slug = re.sub(r"[^a-z0-9]+", "-", r["district_en"].lower()).strip("-")
        if not slug:
            errors.append(f"line {n}: district_en {r['district_en']!r} must contain ASCII letters or digits")
        coord_err = _validate_coords(n, r.get("lat", ""), r.get("lon", ""))
        if coord_err:
            errors.append(coord_err)

    if errors or not rows:
        raise ValueError("\n".join(errors[:20]) or "The place list is empty.")

    tree, villages = {}, {}
    for _, r in rows:
        slug = re.sub(r"[^a-z0-9]+", "-", r["district_en"].lower()).strip("-")
        d = tree.setdefault(slug, {"slug": slug, "district_en": r["district_en"], "district_bn": r["district_bn"], "u": {}})
        upz_key = r["upazila_en"].lower()
        u = d["u"].setdefault(upz_key, {"upazila_en": r["upazila_en"], "upazila_bn": r["upazila_bn"], "n": {}})
        uni_key = r["union_en"].lower()
        w = u["n"].setdefault(uni_key, {"union_en": r["union_en"], "union_bn": r["union_bn"], "settlement_count": 0})
        w["settlement_count"] += 1
        villages.setdefault(slug, []).append([r["village_code"], r["village_bn"], r["village_en"], w["union_en"], u["upazila_en"]])

    districts = []
    for d in tree.values():
        ups = []
        for u in d.pop("u").values():
            unions = list(u.pop("n").values())
            ups.append({**u, "union_count": len(unions), "settlement_count": sum(x["settlement_count"] for x in unions), "unions": unions})
        districts.append({
            **d,
            "upazila_count": len(ups),
            "union_count": sum(x["union_count"] for x in ups),
            "settlement_count": sum(x["settlement_count"] for x in ups),
            "upazilas": ups,
        })
    totals = {
        "districts": len(districts),
        "upazilas": sum(d["upazila_count"] for d in districts),
        "unions_and_wards": sum(d["union_count"] for d in districts),
        "settlements": len(rows),
    }

    _write_json(out_dir / "admin_hierarchy_4level.bn.json", {"totals": totals, "districts": districts})
    shards_dir = out_dir / "villages-bn"
    shards_dir.mkdir(parents=True, exist_ok=True)
    for stale in shards_dir.glob("*.json"):
        if stale.stem not in villages:
            stale.unlink()
    for slug, items in villages.items():
        _write_json(shards_dir / f"{slug}.json", {"columns": ["id", "name_bn", "name_en", "union_or_ward", "upazila"], "rows": items})
    return totals


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.exit(__doc__)
    try:
        totals = build_places(args[0])
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    print(f"{totals['districts']} districts, {totals['upazilas']} upazilas, {totals['unions_and_wards']} unions, {totals['settlements']} villages")


if __name__ == "__main__":
    main()
