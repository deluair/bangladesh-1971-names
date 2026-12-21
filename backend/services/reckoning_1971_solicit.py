"""Intelligent Union-Level Killing-Field Solicitation Engine for 1971 Archive.

Builds a cached, strictly district-isolated Union-Level Evidence Intelligence Index
across all 64 districts and named unions (`union_or_ward != ""` and `upazila != ""`),
combining:
  - Pinpoint-geocoded killing fields (`exact_site` / `settlement_osm`) matched
    strictly within the SAME district by haversine distance (`<= 2.5 km` =>
    TIER_1A_PINPOINT_UNION; `2.5–6.0 km` => TIER_2_ADJACENT_UNION).
  - Name-matched union/village killing fields strictly within the SAME
    `(district, upazila)` => TIER_1B_NAMED_UNION.
  - Upazila-level documented killing fields (`upazila_centroid` or upazila-scoped
    records) matched strictly within the SAME `(district, upazila)` =>
    TIER_3_UPAZILA_DOCUMENTED (never attributed across other upazilas by lat/lon).
  - District-only documented sites (`district_centroid` or no upazila) kept
    strictly in `district_unlocated_sites` (never falsely pinned to a central union).
  - District martyr plaque summaries (`district_martyr_plaques.bn.json`).
  - Blinded Sentinel Anti-Bias Guard (`sentinel_1000_villages.bn.json`): ZERO
    blinded sentinel `village_id`s are ever surfaced in pre-revealed `target_villages`.
  - Dynamic SQLite completion: queries approved rows (`moderation_status = 'approved'`)
    across `submissions` and `multilevel_reports` to automatically drop covered
    villages and advance to the next silent neighbor village.
"""

from __future__ import annotations

import difflib
import json
import math
import os
import re
import sqlite3
import threading
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from services.reckoning_1971_guard import (
        normalize_district_key,
        normalize_upazila_key,
        to_bengali_digits,
    )
except ImportError:  # pragma: no cover - fallback when imported as backend.services.*
    from backend.services.reckoning_1971_guard import (
        normalize_district_key,
        normalize_upazila_key,
        to_bengali_digits,
    )

# ── Constants & Vocabularies ─────────────────────────────────────────────────

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_DATA_DIR = _REPO_ROOT / "public" / "data" / "reckoning-1971"
_DEPLOYED_DATA_DIR = _REPO_ROOT / "dist" / "data" / "reckoning-1971"

TIER_1A = "TIER_1A_PINPOINT_UNION"
TIER_1B = "TIER_1B_NAMED_UNION"
TIER_2 = "TIER_2_ADJACENT_UNION"
TIER_3 = "TIER_3_UPAZILA_DOCUMENTED"

VALID_SOLICIT_TIERS: frozenset[str] = frozenset({TIER_1A, TIER_1B, TIER_2, TIER_3})

TIER_GROUP_RANK: dict[str, int] = {
    TIER_1A: 0,
    TIER_1B: 0,
    TIER_2: 1,
    TIER_3: 2,
}

VALID_RECRUITMENT_CHANNELS: frozenset[str] = frozenset(
    {
        "union_smart_solicitation",
        "organic_browse",
        "blinded_sentinel_probability_sample",
        "single_person_quick_card",
        "partner_custodian",
    }
)
DEFAULT_RECRUITMENT_CHANNEL = "organic_browse"

PINPOINT_RADIUS_KM = 2.5
ADJACENT_RADIUS_KM = 6.0

# Dhaka fallback coordinates sometimes appear on blank/unlocated urban rows.
_DHAKA_FALLBACK_LAT = 23.8103
_DHAKA_FALLBACK_LON = 90.4125
_DHAKA_FALLBACK_TOL = 0.03

_GENERIC_PLACE_TOKENS: frozenset[str] = frozenset(
    {
        "area",
        "bazaar",
        "bazar",
        "bara",
        "boddhobhumi",
        "boro",
        "bridge",
        "camp",
        "canal",
        "char",
        "chhota",
        "choto",
        "city",
        "college",
        "colony",
        "dakkhin",
        "dakshin",
        "district",
        "east",
        "estate",
        "ferry",
        "field",
        "ganj",
        "garden",
        "ghat",
        "gram",
        "grave",
        "hat",
        "hospital",
        "jail",
        "killing",
        "madhya",
        "market",
        "martyr",
        "martyrs",
        "mass",
        "massacre",
        "memorial",
        "mill",
        "mills",
        "nagar",
        "north",
        "para",
        "paschim",
        "police",
        "pond",
        "port",
        "pukur",
        "pur",
        "purba",
        "rail",
        "railway",
        "river",
        "road",
        "sadar",
        "school",
        "south",
        "station",
        "tea",
        "thana",
        "torture",
        "town",
        "union",
        "upazila",
        "uttar",
        "village",
        "ward",
        "west",
    }
)

_PINPOINT_PRECISIONS: frozenset[str] = frozenset(
    {"exact_site", "settlement_osm", "exact", "nearest_village_anchor"}
)
_CENTROID_NON_PINPOINT_PRECISIONS: frozenset[str] = frozenset(
    {"upazila_centroid", "district_centroid", "district_only"}
)


# ── Helpers ──────────────────────────────────────────────────────────────────


def normalize_recruitment_channel(value: str | None) -> str:
    """Validate and normalize an optional recruitment_channel value safely."""
    raw = str(value or "").strip().lower()
    if raw in VALID_RECRUITMENT_CHANNELS:
        return raw
    return DEFAULT_RECRUITMENT_CHANNEL


def resolve_solicit_data_dir(data_dir: str | Path | None = None) -> Path:
    if data_dir is not None:
        return Path(data_dir)
    for env_key in ("BDFACTS_1971_DATA_DIR", "RECKONING_1971_DATA_DIR"):
        env_val = os.getenv(env_key)
        if env_val:
            return Path(env_val)
    if (_DEFAULT_DATA_DIR / "sites_districts_summary.bn.json").is_file():
        return _DEFAULT_DATA_DIR
    if (_DEPLOYED_DATA_DIR / "sites_districts_summary.bn.json").is_file():
        return _DEPLOYED_DATA_DIR
    return _DEFAULT_DATA_DIR


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometres between two WGS-84 points."""
    earth_radius_km = 6371.0088
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lam = math.radians(lon2 - lon1)
    a = (
        math.sin(d_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lam / 2.0) ** 2
    )
    return 2.0 * earth_radius_km * math.asin(min(1.0, math.sqrt(max(0.0, a))))


def _to_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return num


def _is_dhaka_fallback_coord(district_slug: str, lat: float | None, lon: float | None) -> bool:
    if district_slug == "dhaka" or lat is None or lon is None:
        return False
    return (
        abs(lat - _DHAKA_FALLBACK_LAT) < _DHAKA_FALLBACK_TOL
        and abs(lon - _DHAKA_FALLBACK_LON) < _DHAKA_FALLBACK_TOL
    )


def _norm_union_key(name: str | None) -> str:
    if not name:
        return ""
    raw = unicodedata.normalize("NFC", str(name)).strip().lower()
    raw = re.sub(r"\s+", " ", raw)
    return raw


def _name_matches_text(candidate_name: str, haystacks: list[str]) -> bool:
    """Word-boundary match for a non-generic union/village name inside site text."""
    clean = unicodedata.normalize("NFC", str(candidate_name or "")).strip().lower()
    if not clean:
        return False
    is_bengali = bool(re.search(r"[\u0980-\u09ff]", clean))
    min_len = 3 if is_bengali else 4
    if len(clean) < min_len or clean in _GENERIC_PLACE_TOKENS:
        return False
    if is_bengali:
        for hay in haystacks:
            if clean in hay:
                return True
        return False
    pattern = re.compile(r"(?<![a-z0-9])" + re.escape(clean) + r"(?![a-z0-9])")
    for hay in haystacks:
        if pattern.search(hay):
            return True
    return False


def _resolve_upazila_in_district(
    district_slug: str,
    raw_upazila: str,
    upazilas_by_district: dict[str, dict[str, str]],
) -> str | None:
    """Resolve an upazila name strictly within the same district's known upazilas."""
    avail = upazilas_by_district.get(district_slug)
    if not raw_upazila or not avail:
        return None
    stripped = re.sub(r"\([^)]*\)", " ", raw_upazila).strip()
    uk = normalize_upazila_key(stripped)
    if not uk:
        return None
    if uk in avail:
        return uk
    compact = uk.replace(" ", "")
    for key in avail:
        if key.replace(" ", "") == compact:
            return key
    # Handle "Sadar" shorthand (e.g. "Sadar" -> "<district> sadar")
    if uk == "sadar":
        for key in avail:
            if key.endswith(" sadar"):
                return key
    matches = difflib.get_close_matches(uk, list(avail.keys()), n=1, cutoff=0.82)
    if matches:
        return matches[0]
    return None


# ── Index Data Structures ────────────────────────────────────────────────────


@dataclass
class VillageEntry:
    village_id: str
    name_bn: str
    name_en: str
    lat: float | None
    lon: float | None
    status: str
    is_blinded_sentinel: bool
    raw_nearest_site: str
    raw_nearest_site_km: float | None


@dataclass
class UnionSiteMatch:
    site_id: str
    name: str
    category: str
    category_bn: str
    coord_precision: str
    distance_km: float | None
    match_kind: str  # "pinpoint" | "name_matched" | "adjacent" | "upazila"


@dataclass
class UnionRecord:
    district: str
    district_bn: str
    district_slug: str
    upazila: str
    upazila_key: str
    union_or_ward: str
    union_key: str
    villages: list[VillageEntry] = field(default_factory=list)
    pinpoint_sites: dict[str, UnionSiteMatch] = field(default_factory=dict)
    name_matched_sites: dict[str, UnionSiteMatch] = field(default_factory=dict)
    adjacent_sites: dict[str, UnionSiteMatch] = field(default_factory=dict)
    upazila_sites: dict[str, UnionSiteMatch] = field(default_factory=dict)
    # village_id -> (min_distance_km, nearest_site_name) from strictly same-district matched sites
    village_site_proximity: dict[str, tuple[float, str]] = field(default_factory=dict)
    # village_id set directly matched by Tier 1A <= 2.0 km or Tier 1B name match
    directly_documented_vids: set[str] = field(default_factory=set)

    def priority_tier(self) -> str | None:
        if self.pinpoint_sites:
            return TIER_1A
        if self.name_matched_sites:
            return TIER_1B
        if self.adjacent_sites:
            return TIER_2
        if self.upazila_sites:
            return TIER_3
        return None

    def all_documented_sites(self) -> list[dict[str, Any]]:
        """Deduplicated documented sites ordered by strength and proximity."""
        merged: dict[str, UnionSiteMatch] = {}
        for bucket in (
            self.pinpoint_sites,
            self.name_matched_sites,
            self.adjacent_sites,
            self.upazila_sites,
        ):
            for key, match in bucket.items():
                if key not in merged:
                    merged[key] = match
        ordered = sorted(
            merged.values(),
            key=lambda m: (
                {"pinpoint": 0, "name_matched": 1, "adjacent": 2, "upazila": 3}[m.match_kind],
                m.distance_km if m.distance_km is not None else 9999.0,
                m.name,
            ),
        )
        return [
            {
                "id": m.site_id,
                "name": m.name,
                "category": m.category,
                "category_bn": m.category_bn,
                "coord_precision": m.coord_precision,
                "distance_km": m.distance_km,
            }
            for m in ordered
        ]


class UnionSolicitationIndex:
    """In-memory Union-Level Evidence Intelligence Index across all 64 districts."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.blinded_sentinel_ids: frozenset[str] = frozenset()
        self.district_bn_by_slug: dict[str, str] = {}
        self.district_en_by_slug: dict[str, str] = {}
        self.shard_slug_by_key: dict[str, str] = {}
        self.district_plaques: dict[str, dict[str, Any]] = {}
        self.unions: dict[tuple[str, str, str], UnionRecord] = {}
        self.unions_by_district: dict[str, list[UnionRecord]] = {}
        self.unions_by_dist_upz: dict[tuple[str, str], list[UnionRecord]] = {}
        self.upazilas_by_district: dict[str, dict[str, str]] = {}
        self.district_unlocated_sites: dict[str, list[dict[str, Any]]] = {}
        self._build()

    def _build(self) -> None:
        self._load_blinded_sentinels()
        self._load_district_plaques()
        sites_data = self._load_sites_json()
        self._load_village_shards(sites_data)
        self._index_sites(sites_data)

    def _load_blinded_sentinels(self) -> None:
        path = self.data_dir / "sentinel_1000_villages.bn.json"
        if not path.is_file():
            self.blinded_sentinel_ids = frozenset()
            return
        raw = json.loads(path.read_text(encoding="utf-8"))
        rows = raw.get("sentinel_settlements") or raw.get("villages") or []
        ids = {
            str(item.get("village_id") or item.get("id") or "").strip()
            for item in rows
            if isinstance(item, dict)
        }
        ids.discard("")
        self.blinded_sentinel_ids = frozenset(ids)

    def _load_district_plaques(self) -> None:
        path = self.data_dir / "district_martyr_plaques.bn.json"
        if not path.is_file():
            return
        raw = json.loads(path.read_text(encoding="utf-8"))
        for row in raw.get("districts", []):
            if not isinstance(row, dict):
                continue
            dslug = normalize_district_key(row.get("district_en") or row.get("district"))
            if not dslug:
                continue
            if row.get("district_bn"):
                self.district_bn_by_slug[dslug] = str(row["district_bn"]).strip()
            self.district_plaques[dslug] = {
                "primary_plaque_name_bn": str(row.get("primary_plaque_name_bn") or "").strip(),
                "plaque_location_bn": str(row.get("plaque_location_bn") or "").strip(),
                "inscribed_count": row.get("inscribed_count"),
                "canonical_sites_count": int(row.get("canonical_sites_count") or 0),
                "memorialized_sites_count": int(row.get("memorialized_sites_count") or 0),
                "secondary_memorials_count": len(row.get("secondary_memorials_bn") or []),
                "count_note_bn": str(row.get("count_note_bn") or "").strip(),
                "plaque_status": str(row.get("plaque_status") or "").strip(),
            }

    def _load_sites_json(self) -> dict[str, Any]:
        path = self.data_dir / "sites_districts_summary.bn.json"
        if not path.is_file():
            return {"districts": [], "sites": []}
        data = json.loads(path.read_text(encoding="utf-8"))
        for drow in data.get("districts", []):
            if not isinstance(drow, dict):
                continue
            dslug = normalize_district_key(drow.get("district_en") or drow.get("district"))
            if not dslug:
                continue
            if drow.get("district_bn"):
                self.district_bn_by_slug[dslug] = str(drow["district_bn"]).strip()
            if drow.get("district_en"):
                self.district_en_by_slug[dslug] = str(drow["district_en"]).strip()
        return data

    def _load_village_shards(self, sites_data: dict[str, Any]) -> None:
        villages_dir = self.data_dir / "villages-bn"
        if not villages_dir.is_dir():
            return

        # Pre-index valid same-district site names so village nearest_site anchors
        # can NEVER leak across district boundaries.
        same_dist_site_names: set[tuple[str, str]] = set()
        for site in sites_data.get("sites", []):
            if not isinstance(site, dict):
                continue
            sdslug = normalize_district_key(site.get("district_en") or site.get("district"))
            for key in ("name", "name_bn"):
                sname = str(site.get(key) or "").strip()
                if sdslug and sname:
                    same_dist_site_names.add((sdslug, sname))

        # (district_slug, upazila_key, site_name) -> (min_km, lat, lon)
        self._same_upz_anchors: dict[tuple[str, str, str], tuple[float, float, float]] = {}

        for shard_file in sorted(villages_dir.glob("*.json")):
            shard = json.loads(shard_file.read_text(encoding="utf-8"))
            district_name = str(shard.get("district") or shard_file.stem).strip()
            dslug = normalize_district_key(district_name)
            if not dslug:
                continue
            self.shard_slug_by_key[dslug] = shard_file.stem
            self.district_en_by_slug.setdefault(dslug, district_name)
            district_bn = self.district_bn_by_slug.get(dslug, district_name)

            for row in shard.get("rows", []):
                # [id, name_bn, name_en, type, union_or_ward, uow_type, upazila,
                #  lat, lon, status, nearest_site_km, sites_5km, nearest_site]
                if not isinstance(row, list) or len(row) < 13:
                    continue
                union_raw = str(row[4] or "").strip()
                upazila_raw = str(row[6] or "").strip()
                # STRICT RULE: exclude blank union_or_ward or blank upazila rows so
                # Dhaka-fallback coordinates on blank urban rows never contaminate unions.
                if not union_raw or not upazila_raw:
                    continue

                vid = str(row[0] or "").strip()
                if not vid:
                    continue
                name_bn = str(row[1] or "").strip()
                name_en = str(row[2] or "").strip()
                lat = _to_float(row[7])
                lon = _to_float(row[8])
                if _is_dhaka_fallback_coord(dslug, lat, lon):
                    lat, lon = None, None

                status = str(row[9] or "U").strip() or "U"
                nearest_km = _to_float(row[10])
                nearest_site = str(row[12] or "").strip()
                # Strip cross-district nearest_site leakage from village metadata
                if nearest_site and (dslug, nearest_site) not in same_dist_site_names:
                    nearest_site = ""
                    nearest_km = None

                upz_key = normalize_upazila_key(upazila_raw)
                union_key = _norm_union_key(union_raw)
                if not upz_key or not union_key:
                    continue

                self.upazilas_by_district.setdefault(dslug, {}).setdefault(upz_key, upazila_raw)

                ukey = (dslug, upz_key, union_key)
                rec = self.unions.get(ukey)
                if rec is None:
                    rec = UnionRecord(
                        district=district_name,
                        district_bn=district_bn,
                        district_slug=dslug,
                        upazila=upazila_raw,
                        upazila_key=upz_key,
                        union_or_ward=union_raw,
                        union_key=union_key,
                    )
                    self.unions[ukey] = rec
                    self.unions_by_district.setdefault(dslug, []).append(rec)
                    self.unions_by_dist_upz.setdefault((dslug, upz_key), []).append(rec)

                v_entry = VillageEntry(
                    village_id=vid,
                    name_bn=name_bn,
                    name_en=name_en,
                    lat=lat,
                    lon=lon,
                    status=status,
                    is_blinded_sentinel=vid in self.blinded_sentinel_ids,
                    raw_nearest_site=nearest_site,
                    raw_nearest_site_km=nearest_km,
                )
                rec.villages.append(v_entry)

                # Same-district & same-upazila verified pinpoint anchor from shard
                if (
                    nearest_site
                    and nearest_km is not None
                    and nearest_km <= PINPOINT_RADIUS_KM
                    and lat is not None
                    and lon is not None
                ):
                    ak = (dslug, upz_key, nearest_site)
                    prev = self._same_upz_anchors.get(ak)
                    if prev is None or nearest_km < prev[0]:
                        self._same_upz_anchors[ak] = (nearest_km, lat, lon)

    def _record_pinpoint_proximity(
        self,
        *,
        dslug: str,
        site_key: str,
        site_id: str,
        site_name: str,
        category: str,
        category_bn: str,
        coord_precision: str,
        site_lat: float,
        site_lon: float,
    ) -> bool:
        """Match a pinpoint site strictly within `dslug` by haversine distance."""
        matched_any = False
        for union in self.unions_by_district.get(dslug, ()):
            min_dist: float | None = None
            for v in union.villages:
                if v.lat is None or v.lon is None:
                    continue
                d_km = haversine_km(site_lat, site_lon, v.lat, v.lon)
                if min_dist is None or d_km < min_dist:
                    min_dist = d_km
                if d_km <= ADJACENT_RADIUS_KM:
                    prev = union.village_site_proximity.get(v.village_id)
                    if prev is None or d_km < prev[0]:
                        union.village_site_proximity[v.village_id] = (round(d_km, 2), site_name)
                if d_km <= 2.0:
                    union.directly_documented_vids.add(v.village_id)

            if min_dist is None:
                continue
            if min_dist <= PINPOINT_RADIUS_KM:
                matched_any = True
                existing = union.pinpoint_sites.get(site_key)
                rounded = round(min_dist, 2)
                if existing is None or (existing.distance_km is not None and rounded < existing.distance_km):
                    union.pinpoint_sites[site_key] = UnionSiteMatch(
                        site_id=site_id,
                        name=site_name,
                        category=category,
                        category_bn=category_bn,
                        coord_precision=coord_precision,
                        distance_km=rounded,
                        match_kind="pinpoint",
                    )
            elif min_dist <= ADJACENT_RADIUS_KM:
                matched_any = True
                existing = union.adjacent_sites.get(site_key)
                rounded = round(min_dist, 2)
                if existing is None or (existing.distance_km is not None and rounded < existing.distance_km):
                    union.adjacent_sites[site_key] = UnionSiteMatch(
                        site_id=site_id,
                        name=site_name,
                        category=category,
                        category_bn=category_bn,
                        coord_precision=coord_precision,
                        distance_km=rounded,
                        match_kind="adjacent",
                    )
        return matched_any

    def _add_unlocated_site(
        self,
        dslug: str,
        site: dict[str, Any],
        *,
        coord_precision: str,
    ) -> None:
        self.district_unlocated_sites.setdefault(dslug, []).append(
            {
                "id": str(site.get("id") or ""),
                "name": str(site.get("name_bn") or site.get("name") or "").strip(),
                "name_en": str(site.get("name") or "").strip(),
                "category": str(site.get("category") or "boddhobhumi_killing_field"),
                "category_bn": str(site.get("category_bn") or "বধ্যভূমি"),
                "upazila": str(site.get("upazila") or "").strip(),
                "date_1971": site.get("date_1971"),
                "coord_precision": coord_precision,
            }
        )

    def _index_sites(self, sites_data: dict[str, Any]) -> None:
        for idx, raw_site in enumerate(sites_data.get("sites", [])):
            if not isinstance(raw_site, dict):
                continue
            dslug = normalize_district_key(raw_site.get("district_en") or raw_site.get("district"))
            if not dslug:
                continue

            site_id = str(raw_site.get("id") or f"SITE-{idx}")
            site_name = str(raw_site.get("name_bn") or raw_site.get("name") or "").strip()
            site_name_en = str(raw_site.get("name") or "").strip()
            site_settlement = str(raw_site.get("settlement") or "").strip()
            if not site_name:
                continue
            site_key = site_id or f"{dslug}:{site_name.lower()}"

            category = str(raw_site.get("category") or "boddhobhumi_killing_field")
            category_bn = str(raw_site.get("category_bn") or "বধ্যভূমি")
            upazila_raw = str(raw_site.get("upazila") or "").strip()
            raw_prec = str(raw_site.get("coord_precision") or "").strip().lower()
            site_lat = _to_float(raw_site.get("lat"))
            site_lon = _to_float(raw_site.get("lon"))

            # Rule 1a: District-only centroid with no upazila -> strictly unlocated prompt
            if raw_prec in ("district_centroid", "district_only") and not upazila_raw:
                self._add_unlocated_site(dslug, raw_site, coord_precision=raw_prec)
                continue

            # Rule 1b: Explicit pinpoint-geocoded site (exact_site / settlement_osm / non-centroid coords)
            is_explicit_pinpoint = (
                site_lat is not None
                and site_lon is not None
                and (raw_prec in _PINPOINT_PRECISIONS or raw_prec not in _CENTROID_NON_PINPOINT_PRECISIONS)
            )
            if is_explicit_pinpoint:
                if _is_dhaka_fallback_coord(dslug, site_lat, site_lon):
                    self._add_unlocated_site(dslug, raw_site, coord_precision="district_centroid")
                    continue
                matched = self._record_pinpoint_proximity(
                    dslug=dslug,
                    site_key=site_key,
                    site_id=site_id,
                    site_name=site_name,
                    category=category,
                    category_bn=category_bn,
                    coord_precision=raw_prec or "exact_site",
                    site_lat=site_lat,
                    site_lon=site_lon,
                )
                if matched:
                    continue
                if not upazila_raw:
                    self._add_unlocated_site(dslug, raw_site, coord_precision=raw_prec or "exact_site")
                    continue

            # Rule 1c: No pinpoint coords and no upazila -> strictly District Unlocated-Site Prompt
            if not upazila_raw:
                self._add_unlocated_site(dslug, raw_site, coord_precision=raw_prec or "district_centroid")
                continue

            # Rule 1d: Upazila-level documented site -> match STRICTLY within same (district, upazila)
            matched_upz = _resolve_upazila_in_district(dslug, upazila_raw, self.upazilas_by_district)
            if matched_upz is None:
                # Never falsely pin an unmapped/urban thana to a rural upazila
                self._add_unlocated_site(
                    dslug,
                    raw_site,
                    coord_precision=raw_prec or "district_centroid",
                )
                continue

            # Check verified same-upazila shard anchor ONLY if site is NOT explicitly an upazila_centroid
            if raw_prec != "upazila_centroid" and site_name_en:
                anchor = self._same_upz_anchors.get((dslug, matched_upz, site_name_en))
                if anchor is not None:
                    _, a_lat, a_lon = anchor
                    if self._record_pinpoint_proximity(
                        dslug=dslug,
                        site_key=site_key,
                        site_id=site_id,
                        site_name=site_name,
                        category=category,
                        category_bn=category_bn,
                        coord_precision="settlement_osm",
                        site_lat=a_lat,
                        site_lon=a_lon,
                    ):
                        continue

            # Check Tier 1B Name Match strictly inside (dslug, matched_upz)
            raw_texts = [
                unicodedata.normalize("NFC", s).lower()
                for s in (site_name_en, site_name, site_settlement)
                if s
            ]
            # Strip parenthetical qualifiers like "(Dumuria)" when checking a union
            # that shares the upazila/district name, while preserving genuine village
            # names inside parentheses such as "(Baraihat, Dinajpur)".
            primary_haystacks = [re.sub(r"\([^)]*\)", " ", t) for t in raw_texts]
            name_matched_unions: list[tuple[UnionRecord, VillageEntry | None]] = []
            upz_unions = self.unions_by_dist_upz.get((dslug, matched_upz), ())
            for union in upz_unions:
                union_same_as_admin = union.union_key in (matched_upz, dslug)
                union_hays = primary_haystacks if union_same_as_admin else raw_texts
                if _name_matches_text(union.union_or_ward, union_hays):
                    name_matched_unions.append((union, None))
                    continue
                matched_village: VillageEntry | None = None
                for v in union.villages:
                    v_en_same_as_admin = normalize_upazila_key(v.name_en) in (matched_upz, dslug)
                    v_hays = primary_haystacks if v_en_same_as_admin else raw_texts
                    if _name_matches_text(v.name_en, v_hays) or _name_matches_text(v.name_bn, raw_texts):
                        matched_village = v
                        break
                if matched_village is not None:
                    name_matched_unions.append((union, matched_village))

            if name_matched_unions:
                for union, matched_v in name_matched_unions:
                    union.name_matched_sites[site_key] = UnionSiteMatch(
                        site_id=site_id,
                        name=site_name,
                        category=category,
                        category_bn=category_bn,
                        coord_precision=raw_prec or "name_matched",
                        distance_km=0.0,
                        match_kind="name_matched",
                    )
                    if matched_v is not None:
                        union.directly_documented_vids.add(matched_v.village_id)
                        if matched_v.lat is not None and matched_v.lon is not None:
                            # Order neighbor villages inside this union by proximity to matched village
                            for v in union.villages:
                                if v.lat is None or v.lon is None:
                                    continue
                                d_km = round(haversine_km(matched_v.lat, matched_v.lon, v.lat, v.lon), 2)
                                prev = union.village_site_proximity.get(v.village_id)
                                if prev is None or d_km < prev[0]:
                                    union.village_site_proximity[v.village_id] = (d_km, site_name)
                            # Adjacent unions strictly within the SAME (district, upazila) within 6 km
                            for neighbor_u in upz_unions:
                                if neighbor_u is union or site_key in neighbor_u.name_matched_sites:
                                    continue
                                dists = [
                                    haversine_km(matched_v.lat, matched_v.lon, nv.lat, nv.lon)
                                    for nv in neighbor_u.villages
                                    if nv.lat is not None and nv.lon is not None
                                ]
                                if dists:
                                    md = min(dists)
                                    if md <= ADJACENT_RADIUS_KM:
                                        rounded = round(md, 2)
                                        prev_adj = neighbor_u.adjacent_sites.get(site_key)
                                        if prev_adj is None or (
                                            prev_adj.distance_km is not None and rounded < prev_adj.distance_km
                                        ):
                                            neighbor_u.adjacent_sites[site_key] = UnionSiteMatch(
                                                site_id=site_id,
                                                name=site_name,
                                                category=category,
                                                category_bn=category_bn,
                                                coord_precision=raw_prec or "name_matched",
                                                distance_km=rounded,
                                                match_kind="adjacent",
                                            )
                continue

            # Otherwise attach strictly as Upazila-level documented site inside (dslug, matched_upz)
            for union in upz_unions:
                union.upazila_sites[site_key] = UnionSiteMatch(
                    site_id=site_id,
                    name=site_name,
                    category=category,
                    category_bn=category_bn,
                    coord_precision=raw_prec or "upazila_centroid",
                    distance_km=None,
                    match_kind="upazila",
                )


# ── Singleton Cache ──────────────────────────────────────────────────────────

_INDEX_CACHE: dict[str, UnionSolicitationIndex] = {}
_CACHE_LOCK = threading.Lock()


def get_solicitation_index(data_dir: str | Path | None = None) -> UnionSolicitationIndex:
    resolved = resolve_solicit_data_dir(data_dir).resolve()
    key = str(resolved)
    cached = _INDEX_CACHE.get(key)
    if cached is not None:
        return cached
    with _CACHE_LOCK:
        cached = _INDEX_CACHE.get(key)
        if cached is None:
            cached = UnionSolicitationIndex(resolved)
            _INDEX_CACHE[key] = cached
        return cached


def clear_solicitation_cache() -> None:
    with _CACHE_LOCK:
        _INDEX_CACHE.clear()


# ── Dynamic SQLite Coverage Query ────────────────────────────────────────────


def _collect_approved_villages_from_db(db_path: Path) -> set[str]:
    approved: set[str] = set()
    if not db_path.is_file():
        return approved
    try:
        conn = sqlite3.connect(str(db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
    except sqlite3.Error:
        return approved

    try:
        tables = {
            str(r["name"])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "submissions" in tables:
            cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(submissions)").fetchall()
            }
            id_col = "settlement_id" if "settlement_id" in cols else ("village_id" if "village_id" in cols else "")
            if id_col and "moderation_status" in cols:
                rows = conn.execute(
                    f"""
                    SELECT DISTINCT {id_col} AS vid
                    FROM submissions
                    WHERE LOWER(COALESCE(moderation_status, '')) = 'approved'
                      AND COALESCE({id_col}, '') != ''
                    """
                ).fetchall()
                for row in rows:
                    vid = str(row["vid"] or "").strip()
                    if vid:
                        approved.add(vid)

        if "multilevel_reports" in tables:
            cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(multilevel_reports)").fetchall()
            }
            if "settlement_id" in cols and "moderation_status" in cols:
                rows = conn.execute(
                    """
                    SELECT DISTINCT settlement_id AS vid
                    FROM multilevel_reports
                    WHERE LOWER(COALESCE(moderation_status, '')) = 'approved'
                      AND COALESCE(settlement_id, '') != ''
                    """
                ).fetchall()
                for row in rows:
                    vid = str(row["vid"] or "").strip()
                    if vid:
                        approved.add(vid)
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return approved


def _load_approved_village_ids(
    db_path: str | Path | None,
    multilevel_db_path: str | Path | None = None,
) -> set[str]:
    paths: list[Path] = []
    if db_path is not None:
        paths.append(Path(db_path))
    if multilevel_db_path is not None:
        ml_p = Path(multilevel_db_path)
        if not any(ml_p.resolve() == p.resolve() for p in paths if p.exists()):
            paths.append(ml_p)
    approved: set[str] = set()
    for p in paths:
        approved.update(_collect_approved_villages_from_db(p))
    return approved


# ── Plain Bangla Prompt Builder (Zero Em-Dashes) ─────────────────────────────


def _build_union_prompt_bn(
    union: UnionRecord,
    tier: str,
    documented_sites: list[dict[str, Any]],
    silent_villages_needed: int,
) -> str:
    bn_silent = to_bengali_digits(silent_villages_needed)
    bn_sites = to_bengali_digits(len(documented_sites))
    if tier in (TIER_1A, TIER_1B):
        return (
            f"এই ইউনিয়নে {bn_sites}টি নথিভুক্ত বধ্যভূমি বা গণহত্যার স্থান রয়েছে, "
            f"কিন্তু পাশের {bn_silent}টি গ্রামের তথ্য এখনো নথিতে নেই। "
            "আপনার জানা তথ্য যোগ করুন বা কোনো ঘটনা না ঘটলে 'কোনো হত্যাকাণ্ড হয়নি' নিশ্চিত করুন।"
        )
    if tier == TIER_2:
        return (
            f"এই ইউনিয়নের খুব কাছেই {bn_sites}টি নথিভুক্ত বধ্যভূমি রয়েছে, "
            f"কিন্তু এই ইউনিয়নের {bn_silent}টি গ্রামের তথ্য এখনো অজানা। "
            "আপনার জানা তথ্য যোগ করুন বা কোনো ঘটনা না ঘটলে 'কোনো হত্যাকাণ্ড হয়নি' নিশ্চিত করুন।"
        )
    return (
        f"এই উপজেলায় {bn_sites}টি নথিভুক্ত বধ্যভূমি বা গণহত্যার স্থান রয়েছে, "
        f"কিন্তু এই ইউনিয়নের {bn_silent}টি গ্রামের তথ্য এখনো নথিতে নেই। "
        "জানা তথ্য যোগ করুন বা কোনো ঘটনা না ঘটলে 'কোনো হত্যাকাণ্ড হয়নি' নিশ্চিত করুন।"
    )


def _normalize_tier_filter(tier: str | None) -> set[str] | None:
    if not tier:
        return None
    raw = str(tier).strip().upper()
    if raw in ("ALL", ""):
        return None
    if raw in ("TIER1", "TIER_1", "TIER1_DOCUMENTED"):
        return {TIER_1A, TIER_1B}
    if raw in ("TIER1A", TIER_1A):
        return {TIER_1A}
    if raw in ("TIER1B", TIER_1B):
        return {TIER_1B}
    if raw in ("TIER2", "TIER_2", TIER_2):
        return {TIER_2}
    if raw in ("TIER3", "TIER_3", TIER_3):
        return {TIER_3}
    if raw in VALID_SOLICIT_TIERS:
        return {raw}
    return None


# ── Public Plan Query API ────────────────────────────────────────────────────


def get_smart_solicitation_plan(
    data_dir: str | Path | None = None,
    db_path: str | Path | None = None,
    *,
    multilevel_db_path: str | Path | None = None,
    district: str | None = None,
    upazila: str | None = None,
    union_or_ward: str | None = None,
    tier: str | None = None,
    limit: int = 12,
    villages_per_union: int = 8,
) -> dict[str, Any]:
    """Compute the dynamic, anti-bias Union-Level Killing-Field Solicitation Plan."""
    index = get_solicitation_index(data_dir)
    approved_vids = _load_approved_village_ids(db_path, multilevel_db_path=multilevel_db_path)

    limit_clamped = max(1, min(100, int(limit or 12)))
    vpu_clamped = max(1, min(50, int(villages_per_union or 8)))

    # Normalize optional query filters
    district_slug: str | None = None
    if district and str(district).strip():
        cand = str(district).strip()
        # Support Bangla district name lookup too
        bn_match = next(
            (slug for slug, bn in index.district_bn_by_slug.items() if bn == cand),
            None,
        )
        district_slug = bn_match or normalize_district_key(cand)

    upazila_filter_key: str | None = None
    if upazila and str(upazila).strip():
        if district_slug:
            upazila_filter_key = (
                _resolve_upazila_in_district(district_slug, str(upazila), index.upazilas_by_district)
                or normalize_upazila_key(str(upazila))
            )
        else:
            upazila_filter_key = normalize_upazila_key(str(upazila))

    union_filter_key = _norm_union_key(union_or_ward) if union_or_ward and str(union_or_ward).strip() else None
    allowed_tiers = _normalize_tier_filter(tier)

    # Compute national summary + per-district counts + candidate union records
    tier1_unions_total = 0
    tier1a_unions_total = 0
    tier1b_unions_total = 0
    tier1_silent_needed_total = 0
    tier2_unions_total = 0
    tier2_silent_needed_total = 0
    tier3_unions_total = 0
    district_tier1_counts: dict[str, int] = {}

    candidates: list[tuple[int, float, int, str, str, str, dict[str, Any]]] = []

    for union in index.unions.values():
        utier = union.priority_tier()
        non_sentinel_silent: list[VillageEntry] = []
        approved_in_union = 0
        documented_in_union = 0

        for v in union.villages:
            is_approved = v.village_id in approved_vids
            if is_approved:
                approved_in_union += 1
            if v.village_id in union.directly_documented_vids or (v.status == "D" and bool(v.raw_nearest_site)):
                documented_in_union += 1
            if not v.is_blinded_sentinel and not is_approved:
                non_sentinel_silent.append(v)

        silent_count = len(non_sentinel_silent)

        if utier == TIER_1A:
            tier1_unions_total += 1
            tier1a_unions_total += 1
            tier1_silent_needed_total += silent_count
            district_tier1_counts[union.district_slug] = district_tier1_counts.get(union.district_slug, 0) + 1
        elif utier == TIER_1B:
            tier1_unions_total += 1
            tier1b_unions_total += 1
            tier1_silent_needed_total += silent_count
            district_tier1_counts[union.district_slug] = district_tier1_counts.get(union.district_slug, 0) + 1
        elif utier == TIER_2:
            tier2_unions_total += 1
            tier2_silent_needed_total += silent_count
        elif utier == TIER_3:
            tier3_unions_total += 1

        if utier is None:
            continue

        # Apply query filters
        if district_slug and union.district_slug != district_slug:
            continue
        if upazila_filter_key and union.upazila_key != upazila_filter_key:
            continue
        if union_filter_key and union.union_key != union_filter_key:
            continue
        if allowed_tiers is not None and utier not in allowed_tiers:
            continue
        if silent_count == 0 and not union_filter_key:
            continue

        pinpoint_n = len(union.pinpoint_sites)
        name_matched_n = len(union.name_matched_sites)
        adjacent_n = len(union.adjacent_sites)
        upazila_n = len(union.upazila_sites)

        evidence_weight = (
            pinpoint_n * 5.0
            + name_matched_n * 4.0
            + adjacent_n * 2.0
            + upazila_n * 1.5
        )
        priority_score = round(evidence_weight * math.log1p(silent_count), 4)

        doc_sites = union.all_documented_sites()
        primary_site_name = doc_sites[0]["name"] if doc_sites else ""

        # Order non-sentinel silent villages closest to the documented killing field
        prox_map = union.village_site_proximity

        def _village_sort_key(
            v: VillageEntry,
            _pm: dict[str, tuple[float, str]] = prox_map,
        ) -> tuple[int, float, int, str, str]:
            prox = _pm.get(v.village_id)
            if prox is not None:
                return (0, prox[0], 0 if v.status != "D" else 1, v.name_bn, v.village_id)
            if v.raw_nearest_site and v.raw_nearest_site_km is not None:
                return (1, v.raw_nearest_site_km, 0 if v.status != "D" else 1, v.name_bn, v.village_id)
            return (2, 9999.0, 0 if v.status != "D" else 1, v.name_bn, v.village_id)

        ordered_silent = sorted(non_sentinel_silent, key=_village_sort_key)
        target_villages: list[dict[str, Any]] = []
        for v in ordered_silent[:vpu_clamped]:
            prox = union.village_site_proximity.get(v.village_id)
            if prox is not None:
                v_dist, v_site = prox
            elif v.raw_nearest_site and v.raw_nearest_site_km is not None:
                v_dist, v_site = round(v.raw_nearest_site_km, 2), v.raw_nearest_site
            else:
                v_dist, v_site = None, primary_site_name
            target_villages.append(
                {
                    "village_id": v.village_id,
                    "name_bn": v.name_bn or v.name_en,
                    "name_en": v.name_en,
                    "distance_km": v_dist,
                    "nearest_site_name": v_site,
                    "status": v.status,
                    "blinded_sentinel_excluded": False,
                }
            )

        card = {
            "district": union.district,
            "district_bn": union.district_bn,
            "district_slug": index.shard_slug_by_key.get(union.district_slug, union.district_slug),
            "upazila": union.upazila,
            "union_or_ward": union.union_or_ward,
            "priority_tier": utier,
            "priority_score": priority_score,
            "documented_sites": doc_sites,
            "district_plaque_summary": index.district_plaques.get(union.district_slug),
            "total_villages": len(union.villages),
            "documented_villages_count": documented_in_union,
            "approved_citizen_villages_count": approved_in_union,
            "silent_villages_needed": silent_count,
            "prompt_bn": _build_union_prompt_bn(union, utier, doc_sites, silent_count),
            "target_villages": target_villages,
        }
        candidates.append(
            (
                TIER_GROUP_RANK[utier],
                -priority_score,
                -silent_count,
                union.district,
                union.upazila,
                union.union_or_ward,
                card,
            )
        )

    candidates.sort(key=lambda item: item[:6])
    priority_unions = [item[6] for item in candidates[:limit_clamped]]

    # District-level unlocated sites (ONLY populated when a district is selected)
    unlocated_for_district: list[dict[str, Any]] = []
    unlocated_prompt_bn = ""
    if district_slug:
        unlocated_for_district = list(index.district_unlocated_sites.get(district_slug, ()))
        if unlocated_for_district:
            bn_cnt = to_bengali_digits(len(unlocated_for_district))
            unlocated_prompt_bn = (
                f"এই জেলায় আরও {bn_cnt}টি নথিভুক্ত বধ্যভূমির সুনির্দিষ্ট ইউনিয়ন বা গ্রাম চিহ্নিত হয়নি। "
                "আপনার ইউনিয়নের হলে জানান।"
            )

    # Districts & upazilas selector metadata for the frontend
    all_district_slugs = sorted(
        set(index.unions_by_district.keys()) | set(index.district_unlocated_sites.keys())
    )
    districts_available = [
        {
            "district": index.district_en_by_slug.get(slug, slug),
            "district_bn": index.district_bn_by_slug.get(slug, index.district_en_by_slug.get(slug, slug)),
            "district_slug": index.shard_slug_by_key.get(slug, slug),
            "tier1_unions": district_tier1_counts.get(slug, 0),
            "unlocated_sites": len(index.district_unlocated_sites.get(slug, ())),
        }
        for slug in all_district_slugs
    ]
    districts_available.sort(key=lambda d: d["district_bn"])

    upazilas_available: list[str] = []
    if district_slug and district_slug in index.upazilas_by_district:
        upazilas_available = sorted(index.upazilas_by_district[district_slug].values())

    unlocated_total = sum(len(v) for v in index.district_unlocated_sites.values())

    return {
        "national_summary": {
            "total_named_unions": len(index.unions),
            "tier1_documented_unions": tier1_unions_total,
            "tier1_pinpoint_unions": tier1a_unions_total,
            "tier1_named_unions": tier1b_unions_total,
            "tier1_silent_villages_needed": tier1_silent_needed_total,
            "tier2_adjacent_unions": tier2_unions_total,
            "tier2_villages_needed": tier2_silent_needed_total,
            "tier3_upazila_unions": tier3_unions_total,
            "district_unlocated_sites_total": unlocated_total,
            "blinded_sentinel_protected_count": len(index.blinded_sentinel_ids),
            "approved_villages_already_covered": len(approved_vids),
        },
        "filters": {
            "district": district,
            "district_slug": district_slug,
            "upazila": upazila,
            "union_or_ward": union_or_ward,
            "tier": tier,
            "limit": limit_clamped,
            "villages_per_union": vpu_clamped,
        },
        "districts_available": districts_available,
        "upazilas_available": upazilas_available,
        "priority_unions": priority_unions,
        "district_unlocated_sites": unlocated_for_district,
        "district_unlocated_prompt_bn": unlocated_prompt_bn,
        "anti_bias_guard": {
            "recruitment_channel": "union_smart_solicitation",
            "separated_from_channel": "blinded_sentinel_probability_sample",
            "blinded_sentinel_villages_excluded": True,
            "blinded_sentinel_protected_count": len(index.blinded_sentinel_ids),
            "note_bn": (
                "বুদ্ধিমান ইউনিয়ন আহ্বান থেকে প্রাপ্ত তথ্য আলাদা চ্যানেলে সংরক্ষিত হয় এবং "
                "১,০০০টি গোপন নমুনা গ্রাম থেকে সম্পূর্ণ পৃথক রাখা হয়, যাতে জাতীয় পরিসংখ্যান নিরপেক্ষ থাকে।"
            ),
            "note_en": (
                "Submissions launched from union_smart_solicitation are tagged separately from "
                "blinded_sentinel_probability_sample so Horvitz-Thompson and MSE estimators remain unbiased."
            ),
        },
    }
