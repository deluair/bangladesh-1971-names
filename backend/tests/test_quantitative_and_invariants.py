"""Quantitative estimator invariants, anti-double-counting theorems, and regression tests."""

from __future__ import annotations

import json
import math
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import build_places
import map as map_tool
import pytest
import review
from app import app
from fastapi.testclient import TestClient
from routers.reckoning_1971_roster import (
    _roster_db,
    _subnet_prefix,
    get_chapman_estimator,
)
from services import reckoning_1971_guard as guard
from services import reckoning_1971_identity as identity
from services import reckoning_1971_multilevel as ml
from shared import limiter
from starlette.requests import Request

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "tools"
API = "/api/1971-roster"
ADMIN = {"x-admin-token": os.environ["BDFACTS_1971_ADMIN_TOKEN"]}
client = TestClient(app)


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "quant.db"
    for var in (
        "RECKONING_1971_ROSTER_DB_PATH",
        "BDFACTS_1971_MULTILEVEL_DB_PATH",
        "BDFACTS_1971_AUDIT_DB_PATH",
        "BDFACTS_1971_DB_PATH",
    ):
        monkeypatch.setenv(var, str(db_path))
    limiter.reset()
    return db_path


def _submit(name: str = "শহীদ", ip: str = "198.51.100.70", **extra):
    body = {
        "geo_level": "village",
        "district_slug": "bagerhat",
        "upazila_en": "Bagerhat Sadar",
        "union_en": "Baruipara",
        "settlement_id": "VIL_01_08_142_010",
        "report_type": "INDIVIDUAL_KILLING",
        "named_martyrs": [{"name": name}],
        **extra,
    }
    return client.post(f"{API}/multilevel-submit", json=body, headers={"x-real-ip": ip})


def _adjudicate(rid: str, action: str = "approve"):
    return client.post(
        f"{API}/admin/adjudicate",
        headers=ADMIN,
        json={"record_id": rid, "action": action, "reviewer": "auditor", "note": "verified"},
    )


# ── 1. Chapman (1951) / Sekar-Deming (1949) / Seber (1970) MSE Invariants ────


@pytest.mark.parametrize(
    ("n1", "n2", "m"),
    [
        (100, 80, 20),
        (1162, 450, 85),
        (50, 50, 0),
        (50, 50, 50),
        (1000, 200, 1),
        (10000, 5000, 1234),
        (7, 13, 3),
    ],
)
def test_chapman_mse_exact_identities_and_conservation(n1, n2, m):
    res = guard.compute_chapman_mse(n1, n2, m)
    n_obs = n1 + n2 - m
    expected_n_hat = ((n1 + 1) * (n2 + 1)) / (m + 1) - 1.0
    expected_n_00 = ((n1 - m) * (n2 - m)) / (m + 1)
    expected_var = ((n1 + 1) * (n2 + 1) * (n1 - m) * (n2 - m)) / (((m + 1) ** 2) * (m + 2))

    assert res["observed_unique"] == n_obs
    assert res["n_hat"] == round(expected_n_hat, 2)
    assert res["n_00"] == round(expected_n_00, 2)
    assert res["variance"] == round(expected_var, 4)
    assert res["se"] == round(math.sqrt(expected_var), 2)
    assert res["estimable"] is True

    # Conservation and ordering invariants
    assert res["ci_95_low"] >= n_obs
    assert res["ci_95_low"] <= res["n_hat"] <= res["ci_95_high"]
    assert res["ci_95_log_low"] >= n_obs
    assert res["ci_95_log_low"] <= res["n_hat"] <= res["ci_95_log_high"]
    assert round(res["coverage_rate_pct"] + res["undocumented_share_pct"], 2) == 100.0

    # Sekar-Deming (1949) comparison
    if m > 0:
        assert res["sekar_deming_n_hat"] == round((n1 * n2) / m, 2)
        assert res["sekar_deming_n_hat"] >= res["n_hat"] or abs(res["sekar_deming_n_hat"] - res["n_hat"]) < 1.0
    else:
        assert res["sekar_deming_n_hat"] is None


def test_chapman_mse_boundary_and_invalid_inputs():
    # Empty list degeneracy
    empty = guard.compute_chapman_mse(0, 0, 0)
    assert empty["estimable"] is False
    assert empty["n_hat"] == 0.0
    assert empty["coverage_rate_pct"] == 0.0
    assert empty["undocumented_share_pct"] == 0.0
    assert empty["validity_warning"] is not None

    one_empty = guard.compute_chapman_mse(100, 0, 0)
    assert one_empty["estimable"] is False
    assert one_empty["n_00"] == 0.0

    # Invalid types and domains must fail closed
    for bad in (
        (True, 10, 1),
        (10, False, 0),
        (10, 10, True),
        (10.5, 10, 2),
        (float("nan"), 10, 2),
        (float("inf"), 10, 2),
        (-1, 10, 0),
        (10, -5, 0),
        (10, 10, -1),
        (10, 5, 6),
    ):
        with pytest.raises((TypeError, ValueError)):
            guard.compute_chapman_mse(*bad)


# ── 2. Hierarchical Rollup Anti-Double-Counting, Distinct Martyrs & NSUM ─────


def test_hierarchical_rollup_bounds_theorem_and_witness_dedup(isolated_db):
    # 10 corroborating witnesses for one massacre on the same date -> median, NOT 10x sum
    witness_estimates = [80, 90, 100, 100, 105, 110, 110, 115, 120, 150]
    for i, est in enumerate(witness_estimates):
        r = _submit(
            name="মোঃ আবদুল করিম",
            ip=f"198.51.101.{i + 1}",
            report_type="KILLING_OR_MASSACRE",
            incident_date="1971-05-20",
            estimated_killed=est,
            named_martyrs=[{"name": "মোঃ আবদুল করিম" if i % 2 == 0 else "শহীদ আবদুল করীম"}],
        )
        assert r.status_code == 201
        assert _adjudicate(r.json()["report_id"]).status_code == 200

    # Add an undated summary for the same village -> must NOT double-count dated named martyrs or killed
    r_undated = _submit(
        name="আবদুল করিম",
        ip="198.51.101.50",
        report_type="KILLING_OR_MASSACRE",
        incident_date="",
        estimated_killed=95,
        named_martyrs_count=1,
        named_martyrs=[{"name": "আবদুল করিম"}],
    )
    assert r_undated.status_code == 201
    assert _adjudicate(r_undated.json()["report_id"]).status_code == 200

    # Add a district-level report (250) and union-level report (140) above this village
    r_dist = client.post(
        f"{API}/multilevel-submit",
        json={
            "geo_level": "district",
            "district_slug": "bagerhat",
            "report_type": "MEMORIAL_OR_PLAQUE",
            "estimated_killed": 250,
            "narrative_bn": "জেলা স্মৃতিফলকের তথ্য।",
        },
        headers={"x-real-ip": "198.51.101.60"},
    )
    assert r_dist.status_code == 201
    assert _adjudicate(r_dist.json()["report_id"]).status_code == 200

    r_uni = client.post(
        f"{API}/multilevel-submit",
        json={
            "geo_level": "union",
            "district_slug": "bagerhat",
            "upazila_en": "Bagerhat Sadar",
            "union_en": "Baruipara",
            "report_type": "KILLING_OR_MASSACRE",
            "estimated_killed": 140,
            "narrative_bn": "ইউনিয়ন পর্যায়ের সাক্ষ্য।",
        },
        headers={"x-real-ip": "198.51.101.61"},
    )
    assert r_uni.status_code == 201
    assert _adjudicate(r_uni.json()["report_id"]).status_code == 200

    rollup = ml.compute_hierarchical_rollup(db_path=isolated_db, district_slug="bagerhat")
    vil_key = "ADMIN:VIL:bagerhat:VIL_01_08_142_010"
    assert rollup["by_canonical_key"][vil_key]["deduplicated_killed"] == 107.5  # median of witness_estimates
    assert rollup["by_canonical_key"][vil_key]["deduplicated_named_martyrs"] == 1

    bounds = rollup["anti_double_count_bounds"]
    naive_sum = sum(
        rollup["by_level"][lvl]["deduplicated_estimated_killed"] for lvl in ml.GEO_LEVELS
    )
    # Core anti-double-counting theorem: 0 <= lower_bound <= reconciled_envelope <= naive_sum
    assert 0.0 <= bounds["non_overlapping_lower_bound"] <= bounds["hierarchical_reconciled_envelope"] <= naive_sum
    assert bounds["non_overlapping_lower_bound"] == 107.5
    assert bounds["hierarchical_reconciled_envelope"] == 250.0


def test_distinct_individual_martyrs_same_village_do_not_collapse(isolated_db):
    # Two distinct martyrs submitted via individual cards in the same village on the same date
    r1 = _submit(
        ip="198.51.102.1",
        incident_date="1971-05-20",
        estimated_killed=1,
        named_martyrs=[{"name": "আবদুল করিম", "father_or_husband_name": "জব্বার আলী"}],
    )
    r2 = _submit(
        ip="198.51.102.2",
        incident_date="1971-05-20",
        estimated_killed=1,
        named_martyrs=[{"name": "হরিপদ দাস", "father_or_husband_name": "নরেন্দ্র দাস"}],
    )
    # Third martyr shares a common name with r1, but has a DIFFERENT father -> still distinct!
    r3 = _submit(
        ip="198.51.102.3",
        incident_date="1971-05-20",
        estimated_killed=1,
        named_martyrs=[{"name": "মোঃ আবদুল করীম", "father_or_husband_name": "রহমত আলী"}],
    )
    for r in (r1, r2, r3):
        assert r.status_code == 201
        assert _adjudicate(r.json()["report_id"]).status_code == 200

    rollup = ml.compute_hierarchical_rollup(db_path=isolated_db)
    vil_key = "ADMIN:VIL:bagerhat:VIL_01_08_142_010"
    assert rollup["by_canonical_key"][vil_key]["deduplicated_named_martyrs"] == 3
    assert rollup["by_canonical_key"][vil_key]["deduplicated_killed"] == 3.0


def test_zero_vs_killing_conflict_never_dilutes_killing_estimate(isolated_db):
    r_kill = _submit(name="শহীদ এক", ip="198.51.103.1", estimated_killed=24)
    r_zero = _submit(
        name="শূন্য",
        ip="198.51.103.2",
        report_type="CONFIRMED_NO_KILLINGS_1971",
        estimated_killed=0,
    )
    assert r_kill.status_code == 201 and r_zero.status_code == 201
    assert _adjudicate(r_kill.json()["report_id"]).status_code == 200
    assert _adjudicate(r_zero.json()["report_id"]).status_code == 200

    rollup = ml.compute_hierarchical_rollup(db_path=isolated_db)
    meta = rollup["by_canonical_key"]["ADMIN:VIL:bagerhat:VIL_01_08_142_010"]
    assert meta["deduplicated_killed"] == 24.0
    assert meta["is_confirmed_zero"] is False
    assert meta["has_zero_killing_conflict"] is True
    assert rollup["confirmed_zero"] == 0


def test_nsum_deduplicates_duplicate_village_reports_and_computes_wilson_ci(isolated_db):
    # 5 witnesses in village A report 100 households, 50 erased (50%)
    for i in range(5):
        r = _submit(
            name=f"গ্রাম ক {i}",
            ip=f"198.51.104.{i + 1}",
            settlement_id="VIL_01_08_142_010",
            nsum_para_total_households_1971=100,
            nsum_erased_families_count=50,
        )
        assert r.status_code == 201
        assert _adjudicate(r.json()["report_id"]).status_code == 200

    # 1 witness in village B reports 100 households, 0 erased (0%)
    r_b = _submit(
        name="গ্রাম খ",
        ip="198.51.104.20",
        settlement_id="VIL_01_08_142_010_89083",
        nsum_para_total_households_1971=100,
        nsum_erased_families_count=0,
    )
    assert r_b.status_code == 201
    assert _adjudicate(r_b.json()["report_id"]).status_code == 200

    rollup = ml.compute_hierarchical_rollup(db_path=isolated_db)
    nsum = rollup["nsum_erased_families"]["village"]
    assert nsum["nsum_report_count"] == 6
    assert nsum["unique_geo_keys"] == 2
    assert nsum["total_households_1971"] == 200
    assert nsum["erased_families_count"] == 50
    assert nsum["pooled_erased_rate"] == 0.25
    assert 0.0 < nsum["wilson_ci_95_low"] < 0.25 < nsum["wilson_ci_95_high"] < 1.0

    # Boundary Wilson CI checks
    lo0, hi0 = ml.compute_wilson_ci(0, 100)
    assert lo0 == 0.0 and 0.0 < hi0 < 0.05
    lo1, hi1 = ml.compute_wilson_ci(100, 100)
    assert 0.95 < lo1 < 1.0 and hi1 == 1.0
    assert ml.compute_wilson_ci(0, 0) == (None, None)


def test_multilevel_rejects_inconsistent_killed_and_zero_named_counts(isolated_db):
    bad_killed = _submit(
        name="ক",
        estimated_killed=1,
        named_martyrs=[{"name": "প্রথম"}, {"name": "দ্বিতীয়"}],
    )
    assert bad_killed.status_code == 422

    bad_zero_named = client.post(
        f"{API}/multilevel-submit",
        json={
            "geo_level": "district",
            "district_slug": "bagerhat",
            "report_type": "CONFIRMED_NO_KILLINGS_1971",
            "estimated_killed": 0,
            "named_martyrs_count": 3,
            "narrative_bn": "কোনো হত্যাকাণ্ড হয়নি।",
        },
        headers={"x-real-ip": "198.51.104.99"},
    )
    assert bad_zero_named.status_code == 422


# ── 3. Person Deduplication, Chronology, PII & Estimator Regression Tests ────


def test_person_dedup_reads_father_or_husband_name_and_never_auto_merges():
    a = {
        "settlement_id": "VIL_01_08_142_010",
        "name": "মোঃ আবদুল করিম",
        "father_or_husband_name": "মোঃ জব্বার আলী",
        "age_1971": 32,
        "incident_date": "1971-05-20",
    }
    b_same = {
        "settlement_id": "VIL_01_08_142_010",
        "name": "শহীদ আবদুল করীম",
        "father_or_husband_name": "জব্বার আলি",
        "age_1971": 33,
        "incident_date": "1971-05-20",
    }
    b_diff_father = {
        "settlement_id": "VIL_01_08_142_010",
        "name": "আবদুল করিম",
        "father_or_husband_name": "রহমত উল্লাহ",
        "age_1971": 55,
        "incident_date": "1971-11-10",
    }
    same_res = guard.score_person_dedup_candidate(a, b_same)
    assert same_res["same_block"] is True
    assert same_res["auto_merge"] is False
    assert same_res["comparisons"]["father_spouse"]["status"] == "MATCH"
    assert same_res["recommendation"] == "PROBABLE_DUPLICATE_HUMAN_REVIEW"

    diff_res = guard.score_person_dedup_candidate(a, b_diff_father)
    assert diff_res["auto_merge"] is False
    assert diff_res["comparisons"]["father_spouse"]["status"] == "CONFLICT"
    assert diff_res["recommendation"] == "LIKELY_DISTINCT"


def test_month_precision_post_liberation_anachronism_flagged(tmp_path):
    # Minimal village fixture liberated on 1971-11-25 -> entire 1971-12 is post-liberation
    db_path = tmp_path / "chron.db"
    with guard.guard_db_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO roster_villages (village_id, name_bn, name_en, upazila, district, district_slug, liberation_date) "
            "VALUES ('VIL_CHRON_1', 'পঞ্চগড় গ্রাম', 'Panchagarh Gram', 'Tetulia', 'Panchagarh', 'panchagarh', '1971-11-25')"
        )
    ver = guard.verify_1971_report(
        {
            "village_id": "VIL_CHRON_1",
            "report_type": "KILLING_OR_MASSACRE",
            "event_date_1971": "1971-12",
            "summary_text": "পাকিস্তানি সেনাবাহিনী ডিসেম্বর মাসে এই গ্রামে হামলা চালায়।",
            "deaths_min": 5,
            "deaths_max": 5,
        },
        db_path=db_path,
        data_dir=tmp_path,
    )
    assert "ANACHRONISTIC_POST_LIBERATION_DATE" in ver["flags"]
    assert ver["tier"] == "TIER_5_FLAGGED_REJECTED"


def test_phone_redaction_extended_formats_and_linear_time():
    for fmt in ("(+880) 1712-345678", "(017) 1234-5678", "01712.345.678", "+৮৮০ ১৭১২-৩৪৫৬৭৮"):
        redacted, found = guard.redact_living_pii(f"তথ্য {fmt} সমাপ্ত")
        assert "BD_PHONE" in found
        assert fmt not in redacted
        assert "সমাপ্ত" in redacted

    start = time.perf_counter()
    guard.redact_living_pii("0171 " * 40_000 + "(" * 50_000)
    assert time.perf_counter() - start < 1.0


def test_chapman_estimator_never_crashes_when_tier1_submission_is_suppressed(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "village_ward_sampling_frame.bn.json").write_text(
        json.dumps({
            "generated_on": "2026-12-25",
            "national_totals": {
                "total_settlements": 8,
                "rural_villages": 8,
                "urban_mahallas": 0,
                "districts": 1,
                "archive_documented": 1,
                "near_documented_5km": 2,
                "unsurveyed": 5,
            },
            "districts": [],
        }),
        encoding="utf-8",
    )
    db_path = tmp_path / "est.db"
    monkeypatch.setenv("RECKONING_1971_DATA_DIR", str(data_dir))
    monkeypatch.setenv("RECKONING_1971_ROSTER_DB_PATH", str(db_path))

    with _roster_db() as (conn, _):
        conn.execute(
            "INSERT INTO submissions (submission_id, settlement_id, district, report_type, verdict_tier, moderation_status) "
            "VALUES ('SUB-1', 'VIL_1', 'Bagerhat', 'KILLING_OR_MASSACRE', 'TIER_1_CORROBORATED_ARCHIVE', 'suppressed')"
        )
        conn.commit()

    scope = {"type": "http", "method": "GET", "path": "/api/1971-roster/estimator", "headers": []}
    result = get_chapman_estimator(Request(scope))
    assert result["sampling_frame"]["citizen_reported_settlements"] == 0
    assert result["sampling_frame"]["archive_citizen_overlap"] == 0
    assert result["chapman_mse"]["estimable"] is False


# ── 4. CLI Integrity, Pagination, Place Build & Map Hardening ────────────────


def test_verify_cli_detects_tampered_or_wiped_sealed_perpetrator_note(isolated_db):
    r = _submit("সিলগালা যাচাই", perpetrator_note="সংবেদনশীল তথ্য")
    assert r.status_code == 201
    rid = r.json()["report_id"]

    env = {
        **os.environ,
        "BDFACTS_1971_AUDIT_DB_PATH": str(isolated_db),
        "BDFACTS_1971_MULTILEVEL_DB_PATH": str(isolated_db),
    }
    clean = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env)
    assert clean.returncode == 0

    # Tamper directly with perpetrator_note_sealed in SQLite
    with sqlite3.connect(str(isolated_db)) as conn:
        conn.execute("UPDATE multilevel_reports SET perpetrator_note_sealed = 'বদলে দেওয়া' WHERE report_id = ?", (rid,))
    bad = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env)
    assert bad.returncode == 1
    assert f"{rid}: sealed perpetrator note HMAC invalid" in bad.stdout

    # Empty --head must also fail rather than silently pass
    empty_head = subprocess.run(
        [sys.executable, str(TOOLS_DIR / "verify.py"), "--head", ""],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert empty_head.returncode == 1


def test_review_key_matches_bangla_honorific_and_spelling_variants():
    assert review.key("মোঃ আবদুল করিম") == review.key("শহীদ আবদুল করীম")
    assert review.key("অধ্যাপক সালাহউদ্দীন") == review.key("সালাহউদ্দিন")


def test_build_places_merges_case_variant_upazilas_and_checks_headers(tmp_path):
    bad_csv = tmp_path / "bad_headers.csv"
    bad_csv.write_text("district_en;village_code\nBagerhat;VIL_1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Missing required CSV columns"):
        build_places.build_places(bad_csv, out_dir=tmp_path / "out")

    case_csv = tmp_path / "case.csv"
    case_csv.write_text(
        "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya,অযোধ্যা,VIL_CASE_01,22.65,89.79\n"
        "Bagerhat,বাগেরহাট,bagerhat sadar,বাগেরহাট সদর,baruipara,বারুইপাড়া,Arpara,আড়পাড়া,VIL_CASE_02,22.66,89.80\n",
        encoding="utf-8",
    )
    totals = build_places.build_places(case_csv, out_dir=tmp_path / "out2")
    assert totals == {"districts": 1, "upazilas": 1, "unions_and_wards": 1, "settlements": 2}


def test_map_handles_malformed_named_martyrs_json_safely(tmp_path, isolated_db):
    r = _submit("নিরাপদ মানচিত্র")
    assert r.status_code == 201
    rid = r.json()["report_id"]
    assert _adjudicate(rid).status_code == 200
    with sqlite3.connect(str(isolated_db)) as conn:
        conn.execute("UPDATE multilevel_reports SET named_martyrs_json = '' WHERE report_id = ?", (rid,))

    csv_file = tmp_path / "places.csv"
    csv_file.write_text(
        "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya,অযোধ্যা,VIL_01_08_142_010,22.65,89.79\n",
        encoding="utf-8",
    )
    fc, skipped = map_tool.export_geojson(csv_file, isolated_db)
    assert skipped == 0
    assert len(fc["features"]) == 1
    assert fc["features"][0]["properties"]["names"] == 0


def test_admin_queue_global_priority_and_pagination(isolated_db):
    rids = []
    for i in range(5):
        r = _submit(f"সারি {i}", ip=f"198.51.105.{i + 1}")
        assert r.status_code == 201
        rids.append(r.json()["report_id"])

    # Open a family appeal on the OLDEST item -> must jump to top of page 1 even with limit=2
    ap = client.post(
        f"{API}/takedown",
        json={"record_id": rids[0], "family_appeal_reason": "পারিবারিক সংশোধনের অনুরোধ।"},
    )
    assert ap.status_code == 202

    p1 = client.get(f"{API}/admin/queue?limit=2&offset=0", headers=ADMIN).json()
    p2 = client.get(f"{API}/admin/queue?limit=2&offset=2", headers=ADMIN).json()
    p3 = client.get(f"{API}/admin/queue?limit=2&offset=4", headers=ADMIN).json()

    assert p1["total_count"] == 5
    assert p1["items"][0]["record_id"] == rids[0]
    all_returned = [x["record_id"] for x in p1["items"] + p2["items"] + p3["items"]]
    assert len(all_returned) == 5
    assert set(all_returned) == set(rids)


def test_malformed_json_columns_never_crash_rollup_serializer_or_admin_queue(isolated_db):
    r = _submit("নিরাপদ জেসন")
    assert r.status_code == 201
    rid = r.json()["report_id"]
    assert _adjudicate(rid).status_code == 200

    # Simulate corrupted non-array JSON scalars/objects in SQLite
    with sqlite3.connect(str(isolated_db)) as conn:
        conn.execute(
            "UPDATE multilevel_reports SET named_martyrs_json = '123', source_urls_json = '{\"bad\":true}' WHERE report_id = ?",
            (rid,),
        )

    rollup = ml.compute_hierarchical_rollup(db_path=isolated_db)
    assert rollup["total_reports"] == 1
    assert rollup["by_canonical_key"]["ADMIN:VIL:bagerhat:VIL_01_08_142_010"]["deduplicated_named_martyrs"] == 1

    public_rows = ml.list_public_multilevel_reports(db_path=isolated_db)
    assert len(public_rows) == 1
    assert public_rows[0]["named_martyrs"] == []
    assert public_rows[0]["source_urls"] == []

    q = client.get(f"{API}/admin/queue?status=all", headers=ADMIN)
    assert q.status_code == 200
    row = next(item for item in q.json()["items"] if item["record_id"] == rid)
    assert row["named_martyrs"] == []
    assert row["source_urls"] == []


def test_live_places_mount_serves_hierarchy_and_blocks_traversal():
    res = client.get("/data/reckoning-1971/admin_hierarchy_4level.bn.json")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    body = res.json()
    assert body["totals"]["districts"] >= 1
    assert body["totals"]["settlements"] >= 1

    trav = client.get("/data/reckoning-1971/../../../.env.example")
    assert trav.status_code == 404


# ── 5. Adversarial Hardening, Property & Scale Invariants ────────────────────


def test_non_finite_and_bool_exp_never_bypass_auth_or_dwell_gates(monkeypatch):
    monkeypatch.setenv("RECKONING_1971_GOOGLE_CLIENT_ID", "site-client-id")
    for bad_exp in ("NaN", "Infinity", "-Infinity", float("nan"), float("inf"), True):
        res = identity.verify_google_id_token(
            "dummy-token",
            verifier=lambda _tok, _e=bad_exp: {
                "aud": "site-client-id",
                "iss": "https://accounts.google.com",
                "email_verified": "true",
                "email": "witness@example.org",
                "exp": _e,
            },
        )
        assert res["verified"] is False
        assert res["error"] == "GOOGLE_INVALID_EXPIRY"

    # Non-finite or boolean issued_at must never pass dwell-time checks
    for bad_ts in (float("nan"), float("inf"), float("-inf"), True, False):
        dwell = guard.check_honeypot_and_dwell(bad_ts, now=time.time())
        assert dwell["ok"] is False
        assert dwell["code"] == "INVALID_CHALLENGE_TIMESTAMP"


def test_verify_cli_catches_full_seal_wipe_and_nsum_tampering(isolated_db):
    r = _submit(
        "সিলগালা ও এনএসইউএম",
        perpetrator_note="গোপন সাক্ষ্য",
        nsum_para_total_households_1971=80,
        nsum_erased_families_count=12,
    )
    assert r.status_code == 201
    rid = r.json()["report_id"]

    env = {
        **os.environ,
        "BDFACTS_1971_AUDIT_DB_PATH": str(isolated_db),
        "BDFACTS_1971_MULTILEVEL_DB_PATH": str(isolated_db),
    }
    ok = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env)
    assert ok.returncode == 0

    with sqlite3.connect(str(isolated_db)) as conn:
        orig_note, orig_hmac, orig_flag = conn.execute(
            "SELECT perpetrator_note_sealed, perpetrator_note_hmac, has_sealed_perpetrator_note "
            "FROM multilevel_reports WHERE report_id = ?",
            (rid,),
        ).fetchone()
        # Full 3-column wipe must be caught by CONTENT_RECORDED SHA-256 chain
        conn.execute(
            "UPDATE multilevel_reports SET perpetrator_note_sealed = '', "
            "perpetrator_note_hmac = '', has_sealed_perpetrator_note = 0 WHERE report_id = ?",
            (rid,),
        )
    wiped = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env)
    assert wiped.returncode == 1
    assert f"{rid}: changed after submission" in wiped.stdout

    # Restore seal, tamper NSUM erased count -> must also be caught
    with sqlite3.connect(str(isolated_db)) as conn:
        conn.execute(
            "UPDATE multilevel_reports SET perpetrator_note_sealed = ?, perpetrator_note_hmac = ?, "
            "has_sealed_perpetrator_note = ?, nsum_erased_families_count = 0 WHERE report_id = ?",
            (orig_note, orig_hmac, orig_flag, rid),
        )
    nsum_tampered = subprocess.run(
        [sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env
    )
    assert nsum_tampered.returncode == 1
    assert f"{rid}: changed after submission" in nsum_tampered.stdout


def test_family_withdrawal_cannot_be_bypassed_via_reject_then_approve(isolated_db):
    r = _submit("প্রত্যাহার সুরক্ষা")
    assert r.status_code == 201
    rid = r.json()["report_id"]
    code = r.json()["takedown_reference_code"]

    wd = client.post(f"{API}/takedown", json={"takedown_reference_code": code})
    assert wd.status_code == 200
    assert _adjudicate(rid, "reject").status_code == 200

    # Two-step bypass (suppressed -> rejected -> approve without override) must stay blocked (409)
    blocked = _adjudicate(rid, "approve")
    assert blocked.status_code == 409

    # Explicit family-consented override still succeeds
    allowed = client.post(
        f"{API}/admin/adjudicate",
        headers=ADMIN,
        json={"record_id": rid, "action": "approve", "reviewer": "auditor", "note": "family consented", "override_withdrawal": True},
    )
    assert allowed.status_code == 200


def test_rollup_normalizes_bangla_dates_dedups_cross_date_martyr_and_holds_tree_bounds(isolated_db):
    # Bangla and ASCII digits for the same 1971 date collapse into one bucket;
    # same normalized martyr reported on an adjacent date does not double-count named martyrs.
    r1 = _submit(
        ip="198.51.110.1",
        incident_date="1971-05-20",
        estimated_killed=10,
        named_martyrs=[{"name": "মোঃ আবদুল করিম"}],
    )
    r2 = _submit(
        ip="198.51.110.2",
        incident_date="১৯৭১-০৫-২০",
        estimated_killed=14,
        named_martyrs=[{"name": "শহীদ আবদুল করীম"}],
    )
    r3 = _submit(
        ip="198.51.110.3",
        incident_date="1971-05-21",
        estimated_killed=1,
        named_martyrs=[{"name": "আবদুল করিম"}],
    )
    # Add upper-tier reports across all 4 levels to verify conservation inequality
    r_upz = client.post(
        f"{API}/multilevel-submit",
        json={
            "geo_level": "upazila",
            "district_slug": "bagerhat",
            "upazila_en": "Bagerhat Sadar",
            "report_type": "KILLING_OR_MASSACRE",
            "estimated_killed": 40,
            "narrative_bn": "উপজেলা পর্যায়ের নথি।",
        },
        headers={"x-real-ip": "198.51.110.4"},
    )
    r_uni = client.post(
        f"{API}/multilevel-submit",
        json={
            "geo_level": "union",
            "district_slug": "bagerhat",
            "upazila_en": "Bagerhat Sadar",
            "union_en": "Bemarta",
            "report_type": "KILLING_OR_MASSACRE",
            "estimated_killed": 18,
            "narrative_bn": "বেমরতা ইউনিয়নের নথি।",
        },
        headers={"x-real-ip": "198.51.110.5"},
    )
    for resp in (r1, r2, r3, r_upz, r_uni):
        assert resp.status_code == 201
        assert _adjudicate(resp.json()["report_id"]).status_code == 200

    rollup = ml.compute_hierarchical_rollup(db_path=isolated_db, district_slug="bagerhat")
    vil_key = "ADMIN:VIL:bagerhat:VIL_01_08_142_010"
    assert rollup["by_geo_event"][f"{vil_key}|1971-05-20"]["report_count"] == 2
    assert rollup["by_geo_event"][f"{vil_key}|1971-05-20"]["median_killed"] == 12.0
    assert rollup["by_canonical_key"][vil_key]["deduplicated_named_martyrs"] == 1
    assert rollup["by_canonical_key"][vil_key]["deduplicated_killed"] == 13.0

    bounds = rollup["anti_double_count_bounds"]
    naive_sum = sum(rollup["by_level"][lvl]["deduplicated_estimated_killed"] for lvl in ml.GEO_LEVELS)
    assert 0.0 <= bounds["non_overlapping_lower_bound"] <= bounds["hierarchical_reconciled_envelope"] <= naive_sum
    assert bounds["non_overlapping_lower_bound"] == 31.0  # 13 (Baruipara village) + 18 (disjoint Bemarta union)
    assert bounds["hierarchical_reconciled_envelope"] == 40.0  # max(upazila 40, 13 + 18)


def test_map_deduplicates_corroborating_martyr_variants_and_preserves_distinct_fathers(tmp_path, isolated_db):
    r1 = _submit(
        ip="198.51.111.1",
        named_martyrs=[{"name": "মোঃ আবদুল করিম", "father_or_husband_name": "জব্বার আলী"}],
    )
    r2 = _submit(
        ip="198.51.111.2",
        named_martyrs=[{"name": "শহীদ আবদুল করীম", "father_or_husband_name": "জব্বার আলি"}],
    )
    r3 = _submit(
        ip="198.51.111.3",
        named_martyrs=[{"name": "আবদুল করিম", "father_or_husband_name": "রহমত আলী"}],
    )
    for resp in (r1, r2, r3):
        assert resp.status_code == 201
        assert _adjudicate(resp.json()["report_id"]).status_code == 200

    csv_file = tmp_path / "places.csv"
    csv_file.write_text(
        "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya,অযোধ্যা,VIL_01_08_142_010,22.65,89.79\n",
        encoding="utf-8",
    )
    fc, skipped = map_tool.export_geojson(csv_file, isolated_db)
    assert skipped == 0
    assert len(fc["features"]) == 1
    assert fc["features"][0]["properties"]["names"] == 2


def test_diaspora_phone_c1_csi_and_invalid_age_defenses():
    for diaspora_phone in ("008801712345678", "00880 1712-345678", "০০৮৮০১৭১২৩৪৫৬৭৮"):
        redacted, found = guard.redact_living_pii(f"প্রবাসী {diaspora_phone} শেষ")
        assert "BD_PHONE" in found
        assert diaspora_phone not in redacted
        assert "শেষ" in redacted

    cleaned, _ = guard.strip_unsafe_markup("র\u200d্যাব\x9b2J\x9d0;title\u202e\u200eনিরাপদ")
    assert "\x9b" not in cleaned and "\x9d" not in cleaned and "\u202e" not in cleaned and "\u200e" not in cleaned
    assert "\u200d" in cleaned

    # Negative and 4-digit non-age values must not be silently parsed as valid ages
    res = guard.score_person_dedup_candidate(
        {"village_id": "VIL_1", "name": "আবদুল করিম", "age_1971": -5},
        {"village_id": "VIL_1", "name": "আবদুল করিম", "age_1971": "1050"},
    )
    assert res["comparisons"]["age"]["status"] == "MISSING"
    assert res["auto_merge"] is False


def test_large_contact_flag_lookup_subnet_unwrapping_and_blank_csv_rows(tmp_path, isolated_db):
    identity.store_private_contact(
        isolated_db,
        "MLR-BATCH-1200",
        "multilevel_reports",
        email="editor@example.org",
        verification_method="email_otp",
    )
    ids = [f"MLR-BATCH-{i}" for i in range(1250)]
    flags = identity.lookup_private_contact_flags(isolated_db, ids)
    assert flags["MLR-BATCH-1200"]["verification_method"] == "email_otp"
    assert flags["MLR-BATCH-1200"]["has_verified_contact"] is True

    assert _subnet_prefix("::ffff:198.51.100.42") == "198.51.100.0/24"
    assert _subnet_prefix("2001:db8:abcd:1::9") == "2001:db8:abcd::/48"

    csv_file = tmp_path / "trailing_blank.csv"
    csv_file.write_text(
        "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya,অযোধ্যা,VIL_BLANK_01,22.65,89.79\n"
        ",,,,,,,,,,\n",
        encoding="utf-8",
    )
    totals = build_places.build_places(csv_file, out_dir=tmp_path / "out")
    assert totals == {"districts": 1, "upazilas": 1, "unions_and_wards": 1, "settlements": 1}


def test_limit_body_rejects_oversized_content_length_before_reading_stream():
    resp = client.post(
        f"{API}/takedown",
        content=b"{}",
        headers={"content-length": "500000", "content-type": "application/json"},
    )
    assert resp.status_code == 413
    assert resp.json()["detail"]["error"] == "TOO_LARGE"
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_nsum_rate_and_wilson_ci_reject_nan_inf_bool_and_nonpositive_z():
    for bad_pair in (
        (100, float("nan")),
        (float("nan"), 10),
        (float("inf"), 10),
        (100, float("inf")),
        (100, float("-inf")),
        (True, True),
        (100, True),
        (0, 0),
        (-10, 2),
    ):
        assert ml.compute_nsum_erased_rate(*bad_pair) is None

    for bad_args in (
        (True, 10, 1.96),
        (5, True, 1.96),
        (5, 10, True),
        (5, 10, 0.0),
        (5, 10, -1.96),
        (5, 10, float("nan")),
        (5, 10, float("inf")),
        (float("nan"), 10, 1.96),
        (5, float("inf"), 1.96),
    ):
        assert ml.compute_wilson_ci(*bad_args) == (None, None)


def test_read_sealed_note_detects_flag_mismatch_and_partial_wipe(isolated_db):
    r = _submit("সিলগালা ফ্ল্যাগ", perpetrator_note="গোপন তথ্য ১৯৭১")
    assert r.status_code == 201
    rid = r.json()["report_id"]

    intact = ml.read_sealed_perpetrator_note_for_review(rid, db_path=isolated_db, authorized_reviewer="archivist")
    assert intact["seal_intact"] is True

    # Case 1: Note and HMAC wiped while has_sealed_perpetrator_note remains 1
    with sqlite3.connect(str(isolated_db)) as conn:
        orig_note, orig_hmac = conn.execute(
            "SELECT perpetrator_note_sealed, perpetrator_note_hmac FROM multilevel_reports WHERE report_id = ?",
            (rid,),
        ).fetchone()
        conn.execute(
            "UPDATE multilevel_reports SET perpetrator_note_sealed = '', perpetrator_note_hmac = '' WHERE report_id = ?",
            (rid,),
        )
    wiped = ml.read_sealed_perpetrator_note_for_review(rid, db_path=isolated_db, authorized_reviewer="archivist")
    assert wiped["seal_intact"] is False

    # Case 2: Note and HMAC intact while has_sealed_perpetrator_note flipped to 0
    with sqlite3.connect(str(isolated_db)) as conn:
        conn.execute(
            "UPDATE multilevel_reports SET perpetrator_note_sealed = ?, perpetrator_note_hmac = ?, "
            "has_sealed_perpetrator_note = 0 WHERE report_id = ?",
            (orig_note, orig_hmac, rid),
        )
    unflagged = ml.read_sealed_perpetrator_note_for_review(rid, db_path=isolated_db, authorized_reviewer="archivist")
    assert unflagged["seal_intact"] is False


def test_multilevel_source_urls_block_credentials_localhost_and_ip_literals(isolated_db):
    r = _submit(
        "নিরাপদ ইউআরএল",
        source_urls=[
            "https://archive.example.org/1971/doc-1",
            "https://user:secret@example.org/private",
            "http://localhost:8000/admin",
            "http://127.0.0.1/internal",
            "https://[::1]/loopback",
            "https://",
        ],
    )
    assert r.status_code == 201
    assert r.json()["source_urls"] == ["https://archive.example.org/1971/doc-1"]


def test_diaspora_idd_mobile_normalization_and_review_scheme_guard():
    for raw in ("00880 1712-345678", "008801712345678", "০০৮৮০১৭১২৩৪৫৬৭৮"):
        res = identity.normalize_bd_mobile(raw)
        assert res["valid"] is True
        assert res["e164"] == "+8801712345678"

    with pytest.raises(SystemExit, match="Unsupported --server URL scheme"):
        review._call("file:///etc/passwd", "dummy-token", "/admin/queue")


def test_verify_cli_refuses_false_ok_when_seal_secret_missing_and_preserves_cwd(isolated_db):
    r = _submit("গোপন সিলগালা", perpetrator_note="সিলগালা বক্তব্য")
    assert r.status_code == 201
    rid = r.json()["report_id"]

    env_no_secret = {
        k: v
        for k, v in os.environ.items()
        if k != "BDFACTS_1971_SEAL_SECRET"
    }
    env_no_secret["BDFACTS_1971_AUDIT_DB_PATH"] = str(isolated_db)
    env_no_secret["BDFACTS_1971_MULTILEVEL_DB_PATH"] = str(isolated_db)

    res = subprocess.run(
        [sys.executable, str(TOOLS_DIR / "verify.py")],
        check=False,
        capture_output=True,
        text=True,
        env=env_no_secret,
    )
    assert res.returncode == 1
    assert f"{rid}: sealed perpetrator note cannot be verified" in res.stdout

    # Calling verify.main in-process must not mutate os.getcwd()
    import verify as verify_tool

    before_cwd = os.getcwd()
    with pytest.raises(SystemExit) as exc_info:
        verify_tool.main([])
    assert exc_info.value.code == 0
    assert os.getcwd() == before_cwd
