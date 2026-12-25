# একাত্তরের শহীদের নাম · Names of 1971

A self-hosted archival intake, verification, and demographic-estimation toolkit for collecting the names of people killed or disappeared in Bangladesh in 1971, village by village, while first-hand witnesses are still alive.

> "দাদু বলেছিলেন একদিন কেউ না কেউ এই ফাইল নিতে আসবে।"
> হুমায়ূন আহমেদ, *জলিল সাহেবের পিটিশন*

Someone who was fifteen in 1971 is seventy in 2026 — pressing directly against Bangladesh's life expectancy at birth of **74.93 years** ([World Bank WDI `SP.DYN.LE00.IN`](https://api.worldbank.org/v2/country/BGD/indicator/SP.DYN.LE00.IN?format=json&mrv=5) / UN WPP 2024, 2024 vintage, released 2026-12-16; **72.7 years** in [WHO GHO `WHOSIS_000001`](https://ghoapi.azureedge.net/api/WHOSIS_000001?$filter=SpatialDim%20eq%20%27BGD%27), 2023 vintage, 71.1 male / 74.4 female, verified 2026-12-25) in a country whose median age is **26.30 years** ([UN WPP 2024](https://population.un.org/wpp/assets/Excel%20Files/1_Indicator%20(Standard)/CSV_FILES/WPP2024_Demographic_Indicators_Medium.csv.gz), 2026 projection: **177.82 million** vs **175.69 million** in 2025 [World Bank WDI `SP.POP.TOTL`](https://api.worldbank.org/v2/country/BGD/indicator/SP.POP.TOTL?format=json&mrv=5), released 2026-12-16) and **66.76%** of residents live in rural areas (**33.24%** urban share, [World Bank WDI `SP.URB.TOTL.IN.ZS`](https://api.worldbank.org/v2/country/BGD/indicator/SP.URB.TOTL.IN.ZS?format=json&mrv=5), 2025 vintage, verified 2026-12-25). Field intake is built mobile-first, offline-tolerant, proxy-elder-ready, and paper/CSV-transcribable because **124.24 million** of Bangladesh's **139.95 million** internet connections (**88.8%**) run over mobile networks alongside **191.95 million** mobile subscriptions (BTRC Oct 2026: [Internet](https://btrc.gov.bd/pages/static-pages/6922e0a3933eb65569e27f59), [Mobile](https://btrc.gov.bd/pages/static-pages/6922dda8933eb65569e15c3d), released 2026-12-03, verified 2026-12-25), while only **9.1%** of households own a computer (**3.6%** rural vs **69.6%** rural smartphone ownership, **75.1%** national smartphone ownership; [BBS ICT Q4 FY25-26](https://objectstorage.ap-dcc-gazipur-1.oraclecloud15.com/n/axvjbnqprylg/b/V2Ministry/o/office-bbs/2026/8/6e0b2d74-d67c-4870-aa36-bfb35a24b36c.pdf) & [Annual 2024-25](https://objectstorage.ap-dcc-gazipur-1.oraclecloud15.com/n/axvjbnqprylg/b/V2Ministry/o/office-bbs/2026/6/d3fd947e-bfbe-4d23-9a46-6436bc50f126.pdf), verified 2026-12-25) and **33.68%** of **180.15 million** active handsets remain 2G feature phones ([BTRC Handset Penetration](https://objectstorage.ap-dcc-gazipur-1.oraclecloud15.com/n/axvjbnqprylg/b/V2Ministry/o/office-btrc/2026/11/206a915f-7c25-4862-abb4-59db7b5972e1.pdf), Nov 2026, pub. 2026-12-20, verified 2026-12-25), making shared carrier-grade NAT (CGNAT) and intermittent rural connectivity the norm.

This codebase is extracted from the [1971 archive on BDFacts](https://bdfacts.org/1971-archive). Any school, public library, district association, research group, or diaspora community can run an independent copy.

## বাংলায়

একাত্তরে নিহত ও নিখোঁজ মানুষের নাম গ্রাম ধরে ধরে জমা নেওয়ার একটি স্বনির্ভর ব্যবস্থা। যেকোনো স্কুল, পাঠাগার, জেলা সমিতি বা প্রবাসী সংগঠন নিজের এলাকার জন্য এটি চালাতে পারেন।

- ফর্ম দুটি বাংলায়, মোবাইলেও চলে এবং নেটওয়ার্ক না থাকলে খসড়া ব্রাউজারে নিরাপদে সংরক্ষিত থাকে।
- একজন সম্পাদক যাচাই করার আগে কোনো নাম গৃহীত হয় না।
- পরিবার চাইলে গোপন প্রত্যাহার কোড দিয়ে তাৎক্ষণিকভাবে তথ্য তুলে নিতে পারে।
- কেউ পরে চুপিচুপি নাম, বিবরণ, সিলগালা নোট বা সিদ্ধান্ত বদলালে তা `tools/verify.py`-এ ধরা পড়ে।

প্রযুক্তি এখানে সহজ অংশ। আসল কাজ মানুষের কাছে যাওয়া: স্কুল, মসজিদ, মন্দির, পাঠাগার, মুক্তিযোদ্ধা, গ্রামের প্রবীণ। চালু করতে একজন প্রযুক্তি-জানা মানুষ লাগবে, নিচের ধাপগুলো তাঁর জন্য।

## Safeguards & Guarantees

| Mechanism | Guarantee | Boundary / Limitation |
|---|---|---|
| **Append-only SHA-256 hash chain + content digest** | Every submission, content snapshot (`CONTENT_RECORDED`, covering narrative, geo key, martyrs, NSUM counts, custodian attribution, and seal HMACs), and editorial decision receives a chained SHA-256 entry. `tools/verify.py` verifies chain continuity, payload digests, moderation status parity, published `--head` anchors, and `perpetrator_note_hmac` seals (detecting edits or full seal wipes). | Not a distributed ledger: a host administrator with disk write access could rebuild the entire chain from genesis unless the head hash is periodically anchored externally (e.g., a dated public post). |
| **4-level administrative geocoding** | Reports bind to canonical `ADMIN:{DIST,UPZ,UNI,VIL}:...` keys validated strictly against the operator's compiled place list (`tools/build_places.py`). `tools/map.py` exports deduplicated approved village martyr counts as GeoJSON. | Does not geocode free text; points are emitted only for villages with finite WGS-84 `lat`/`lon` in the CSV. |
| **HMAC-SHA256 identity & seal keys** | Short-lived identity tokens and sealed `perpetrator_note` records are HMAC-signed, with strict finite-timestamp expiry checks. The server refuses to start if any of the 5 required secrets is missing or shorter than 32 chars. | Identity tokens remain valid for 60 minutes until expiry. |
| **Hashed withdrawal codes** | One-time withdrawal codes (`TD-1971-...`) are stored exclusively as SHA-256 digests; a leaked database does not expose them. Family withdrawals cannot be approved again — even after an intermediate `reject` — without explicit `override_withdrawal: true`. | Optional submitter callback details (email/BD mobile) are stored in `private_submitter_contacts` for editors only and never returned on public routes. |
| **Bot defense & IPv6-aware limits** | Optional Cloudflare Turnstile, hidden honeypot fields, upfront + streaming 256 KB body cap, atomic SQLite daily caps per actor, IP/IPv6 `/64` prefix (with IPv4-mapped unwrapping), target place, and global circuit breaker. | Turnstile is inactive until its site and secret keys are configured in `.env`. |
| **Living-person PII scrubbing** | Strips HTML/event handlers, C0/C1 terminal control and bidi sequences, email addresses, BD NIDs, and Bangladeshi mobile numbers (ASCII and Bengali digits, domestic, `+880`, international `00880` diaspora, parenthesized, and dotted formats). | Regex scrubbing can miss unconventional spellings; editors must read every narrative before approval. |
| **Bangla phonetic linkage hints** | `tools/review.py` normalizes honorifics (`মোঃ`, `শহীদ`, `ডাঃ`, `অধ্যাপক`) and orthographic variants (`ি/ী`, `ু/ূ`, `ন/ণ`, `শ/ষ/স`, `উদ্দিন/উদ্দীন`) to flag possible duplicates in the same district. | Strictly advisory — the software never auto-merges people. |
| **Offline-first browser queue** | Unsent drafts persist in `localStorage` under an explicit field allowlist and can be retried once connectivity returns. | Sealed `perpetrator_note` and phone numbers are never written to `localStorage`. |

## Quantitative Methodology & Statistical Invariants

The backend embeds four methodological safeguards designed to prevent common casualty-enumeration biases (double-counting across geographic tiers, multi-witness inflation, survivor-bias erasure, and unquantified capture uncertainty):

1. **Anti-Double-Counting Hierarchical Bounds (`compute_hierarchical_rollup`):** Public tallies include `moderation_status = 'approved'` records only (`TIER_5_FLAGGED_REJECTED` excluded) and forbid naive cross-level summation across `district`, `upazila`, `union`, and `village`. Within any `(canonical_geo_key, event_date_1971)` bucket (normalizing Bengali and ASCII date digits), multiple corroborating witness estimates for a single collective event collapse via the sample median, while distinct normalized named victims (`(phonetic_key, father_or_husband_phonetic_key)`) provide a strict floor without double-counting the same martyr across slightly different dates. Conflicting zero-killing (`CONFIRMED_NO_KILLINGS_1971`) and positive killing reports on the same key are explicitly flagged (`has_zero_killing_conflict`) without diluting the killing median. Across the 4-level administrative tree, every rollup satisfies the conservation inequality:
   $$0 \le L_{\text{disjoint}} \le E_{\text{reconciled}} \le S_{\text{naive}}$$
   where $L_{\text{disjoint}}$ sums strictly non-overlapping leaf nodes, $E_{\text{reconciled}}$ propagates bottom-up $\max(\text{parent}, \sum \text{children})$, and $S_{\text{naive}}$ is the forbidden cross-level sum.

2. **Whole-Para Zero-Survivor NSUM with Wilson 95% CIs:** To capture households wiped out with zero surviving witnesses, reports record pre-war para household counts $H_{1971}$ and completely erased families $E \in [0, H_{1971}]$. Multiple reports from the same `canonical_geo_key` are deduplicated by per-key median before pooling (preserving $E \le H_{1971}$ by median monotonicity), and pooled erased-family rates are paired with exact Wilson (1927) 95% score intervals bounded in $[0, 1]$.

3. **Two-List Capture-Recapture MSE (`compute_chapman_mse`):** Village-level archival coverage diagnostics implement Chapman (1951) and Sekar–Deming (1949) estimators with Seber (1970) variance, normal 95% CIs truncated at $N_{\text{obs}} = n_1 + n_2 - m$, and log-transformed Chao (1987) / Burnham (1987) asymmetric 95% CIs for small overlap $m$:
   $$\hat{N}_{\text{Chapman}} = \frac{(n_1+1)(n_2+1)}{m+1} - 1, \quad \hat{N}_{00} = \frac{(n_1-m)(n_2-m)}{m+1}, \quad \widehat{\operatorname{Var}}(\hat{N}) = \frac{(n_1+1)(n_2+1)(n_1-m)(n_2-m)}{(m+1)^2(m+2)}$$
   Estimates enforce exact percentage conservation ($\text{coverage\%} + \text{undocumented\%} = 100.00\%$), reject non-integral/non-finite inputs, and are explicitly labeled as village-level coverage lower bounds under positive list dependence — never as a national person-level death toll.

4. **Non-Merging Bangla Person Linkage (`score_person_dedup_candidate`) & Chronology Audit:** Candidate pairs block strictly on `(village_id, phonetic_key)`, score corroboration/conflict across `father_or_husband_name`, `age_1971`, and `incident_date`, and enforce `auto_merge = False`. Chronology verification flags day- and month-precision claims exceeding a district's 1971 liberation date by more than 2 days.

## Quick Start

Requires [Node.js](https://nodejs.org) 22+, [uv](https://docs.astral.sh/uv/), and Python 3.9+ for the standalone `tools/` CLI utilities.

```bash
npm ci
python3 tools/new_env.py                              # writes 0600 .env with 5 fresh 256-bit keys
python3 tools/build_places.py data/places.example.csv # 8 real Bagerhat villages for local verification
npm run build
cd backend
uv run --env-file ../.env --with-requirements requirements.txt uvicorn app:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Open `http://127.0.0.1:8000` and replace `SITE_NAME` in `src/main.jsx` with your organization's name.

### Custom Place Lists

Copy `data/places.example.csv` to `data/places.csv`, populate your target area, and run `python3 tools/build_places.py data/places.csv`. Each village requires a unique `village_code` matching `^[A-Za-z0-9_-]{4,80}$` (validated alongside required CSV columns, case-insensitive upazila/union normalization, and optional finite WGS-84 `lat`/`lon`). Rebuilding prunes stale district shards from `public/data/reckoning-1971/villages-bn/` and invalidates the server's file-mtime cache automatically. The national 104,820-settlement register is omitted pending redistribution confirmation.

### Editorial Workflow

```bash
python3 tools/review.py                                            # list pending queue + priority family appeals
python3 tools/review.py approve MLR-... --by "Name" --note "Reason"
python3 tools/review.py reject  MLR-... --by "Name" --note "Reason"
uv run --env-file .env --with-requirements backend/requirements.txt python tools/verify.py
uv run --env-file .env python tools/map.py data/places.csv > map.geojson
```

If a family withdraws a record, `approve` returns HTTP `409` unless `--family-agreed` (`override_withdrawal: true`) is passed explicitly. A public display page of approved names is intentionally left to each deploying archive once editorial verification is underway.

### Production Hardening Checklist

1. Set `RECKONING_1971_DESK_EMAIL` in `.env` to a monitored editorial mailbox.
2. Configure Cloudflare Turnstile keys (`RECKONING_1971_TURNSTILE_SITE_KEY` / `_SECRET_KEY`); Google sign-in and Brevo/SMTP email OTP are optional.
3. Serve behind HTTPS with a reverse proxy (e.g., nginx) that **overwrites** `X-Real-IP` with `$remote_addr` (configuring `ngx_http_realip_module` first if behind Cloudflare). Never expose port `8000` directly.
4. Run daily off-host backups of `data/private/` (using `sqlite3 <db> ".backup <dst>"` for live WAL databases) and `.env` with strict `0600` permissions.
5. Publish the head hash printed by `tools/verify.py` on an append-only external channel, then audit future snapshots with `tools/verify.py --head <PUBLISHED_HASH>`.
6. Keep test records strictly out of production databases.

## Archival Ethics

The software is the easy part. An inaccurate record harms a living family.

- **Two independent sources** before approving a name: a relative and a neighbor, or oral testimony and a primary document/plaque.
- **Never publish unverified accusations.** `perpetrator_note` is HMAC-sealed for archival editors only and never exposed on public endpoints.
- **Never publish the name of a survivor of sexual violence** without explicit, informed consent.
- **Ask gently, and stop when asked.** No witness owes an archive their memory.
- **Honor family takedowns immediately.** Suppress first; resolve disputes afterward.
- **Do not present a local deployment as official** or as BDFacts.

## Field Outreach

One or two maintainers can run the server; durable coverage comes from community trust:

- Start with a single union and interview its oldest residents first.
- Partner with trusted local custodians: head teachers, mosque and temple committees, union parishad secretaries, librarians, and freedom fighters.
- Send student pairs with paper forms and transcribe entries later (or use the built-in bulk CSV template).
- Mobilize diaspora district associations to record telephone interviews with elders at home.
- Read provisional lists back to the village before approval.

## Architecture

FastAPI + SQLite (WAL) backend, React 19 + Vite frontend, and five standalone Python CLI tools under `tools/`.

```mermaid
flowchart LR
    Browser["Browser (React 19 forms + allowlisted offline draft queue)"] -->|"POST /multilevel-submit, /takedown, /auth/*"| API["FastAPI (backend/app.py: 256 KB body cap, headers, rate limits)"]
    API -->|"Validate 4-level place + scrub PII + HMAC seal"| DB["SQLite WAL (multilevel_reports, audit_chain, takedown_appeals, private_submitter_contacts)"]
    Places["data/places.csv"] -->|"tools/build_places.py"| JSON["public/data/reckoning-1971 (hierarchy + district shards)"]
    JSON --> Browser
    JSON --> API
    Editor["Editor CLI (tools/review.py)"] -->|"X-Admin-Token (/admin/queue, /admin/adjudicate)"| API
    DB -->|"tools/verify.py (chain + content SHA-256 + seal HMAC)"| Audit["Published head hash"]
    DB -->|"tools/map.py (approved villages only)"| GeoJSON["GeoJSON points"]
```

### Mounted API Routes

`backend/app.py` mounts only the routes required by self-hosted operation under `/api/1971-roster`:

| Method & Path | Purpose |
|---|---|
| `GET /auth/config` | Public auth capability flags and desk email (zero secrets) |
| `POST /auth/request-otp`, `/auth/verify-otp` | Optional 6-digit single-use email OTP (atomic 5-attempt lockout) |
| `POST /auth/verify-google`, `/auth/verify-partner` | Optional Google ID-token (`aud`/`iss`/`exp` verified) or partner custodian code |
| `POST /multilevel-submit` | Submit a district, upazila, union, or village report (`pending_review`, returns one-time withdrawal code) |
| `GET /multilevel-summary` | Approved-only, level-separated hierarchical rollup with anti-double-counting bounds and deduplicated NSUM Wilson CIs |
| `GET /audit-chain/checkpoint` | Read-only SHA-256 audit chain head hash, sequence count, and verification status |
| `POST /takedown` | Instant reversible suppression via secret code, or deduplicated priority family appeal ticket |
| `GET /admin/queue`, `POST /admin/adjudicate` | Token-gated (`X-Admin-Token`) globally prioritized editor queue and `approve`/`reject`/`suppress` decisions |

### Local Verification

Run the complete local CI suite ([`scripts/verify.sh`](scripts/verify.sh)): privacy/secret/workflow guard, `ruff` lint, example place build, Python `pytest` suite (`84` tests), Node `node --test` suite (`4` tests), and Vite production build:

```bash
bash scripts/verify.sh
```

| Suite | File | Scope |
|---|---|---|
| End-to-end intake & audit | [`backend/tests/test_flow.py`](backend/tests/test_flow.py) | Submission storage, PII scrubbing, withdrawal codes, concurrency, DB tamper detection |
| Security regressions | [`backend/tests/test_attacks.py`](backend/tests/test_attacks.py) | ReDoS/256 KB caps, cross-site Google token reuse, forged proxy headers, IPv6 `/64` bucketing, daily-cap & OTP races, duplicate audit fingerprints, terminal escapes, withdrawal locks |
| CLI tools & API privacy | [`backend/tests/test_tools_and_api.py`](backend/tests/test_tools_and_api.py) | `new_env.py` `0600` keys, `build_places.py`, `map.py` GeoJSON, `review.py`, `verify.py`, sealed notes, partner auth, security headers |
| Quantitative & hardening invariants | [`backend/tests/test_quantitative_and_invariants.py`](backend/tests/test_quantitative_and_invariants.py) | Chapman/Sekar–Deming/Seber MSE identities, $0 \le L \le E \le S$ hierarchical bounds, NSUM Wilson CIs, Bangla phonetic linkage, NaN/Inf auth & dwell guards, full seal-wipe & NSUM tamper detection, two-step withdrawal lock, batched contact-flag lookups |
| Frontend utilities | [`tests/js/utils.test.mjs`](tests/js/utils.test.mjs) | Bengali digit formatting, symmetric half-away-from-zero rounding, NFC/NFD Bangla place search, `langOf` and partial hierarchy guards |

Or run Python tests directly after building example places:

```bash
python3 tools/build_places.py data/places.example.csv
cd backend
uv run --with-requirements requirements.txt --with pytest --with httpx2 pytest tests
```

Some shared service modules and `BDFACTS_` environment variable names originate in the parent BDFacts archive; [`backend/app.py`](backend/app.py) restricts mounted routes to the table above.

### Security

[`backend/tests/test_attacks.py`](backend/tests/test_attacks.py) and [`backend/tests/test_quantitative_and_invariants.py`](backend/tests/test_quantitative_and_invariants.py) encode regressions from the December 2026 security and hardening audits. Report vulnerabilities privately via GitHub Security Advisories rather than public issues.

## Citation

If you use this archival toolkit or its demographic estimation methodology in research or community documentation, cite:

```bibtex
@software{hossen2026bangladesh1971names,
  author       = {Hossen, Md Deluair},
  title        = {{একাত্তরের শহীদের নাম · Names of 1971: Self-Hosted Archival Intake, Verification, and Demographic-Estimation Toolkit}},
  year         = {2026},
  url          = {https://github.com/deluair/bangladesh-1971-names},
  note         = {Extracted from the 1971 Archive on BDFacts (https://bdfacts.org/1971-archive)}
}
```

## License

Code: [MIT](LICENSE). The license covers the software only — the names and testimonies belong to the families.
