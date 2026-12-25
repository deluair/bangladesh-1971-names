# একাত্তরের শহীদের নাম · Names of 1971

A small, self-hosted tool for collecting the names of people killed in Bangladesh in 1971, village by village, while the people who remember them are still alive.

> "দাদু বলেছিলেন একদিন কেউ না কেউ এই ফাইল নিতে আসবে।"
> হুমায়ূন আহমেদ, *জলিল সাহেবের পিটিশন*

Someone who was fifteen in 1971 is seventy in 2026. This code comes from the [1971 archive on BDFacts](https://bdfacts.org/1971-archive). Any school, library, district association or diaspora group can run its own copy.

## বাংলায়

একাত্তরে নিহত মানুষের নাম গ্রাম ধরে ধরে জমা নেওয়ার একটি ছোট ব্যবস্থা। যে কেউ নিজের এলাকার জন্য এটি চালাতে পারেন।

- ফর্ম দুটি বাংলায়, মোবাইলেও চলে।
- একজন সম্পাদক দেখার আগে কোনো নাম গৃহীত হয় না।
- পরিবার চাইলে গোপন কোড দিয়ে তথ্য তুলে নিতে পারে।
- কেউ পরে চুপিচুপি নাম বদলালে তা ধরা পড়ে।

প্রযুক্তি এখানে সহজ অংশ। আসল কাজ মানুষের কাছে যাওয়া: স্কুল, মসজিদ, মন্দির, পাঠাগার, মুক্তিযোদ্ধা, গ্রামের প্রবীণ। চালু করতে একজন প্রযুক্তি-জানা মানুষ লাগবে, নিচের ধাপগুলো তাঁর জন্য।

## What it does

| Technique | What it gives you | What it does not do |
|---|---|---|
| **Hash chain** (the linking idea behind blockchains) | Every submission and every editor decision gets a SHA-256 fingerprint that includes the one before it. A separate fingerprint covers the names, place and story. `tools/verify.py` reports a name, place, story or decision changed directly in the database. | It is not a blockchain: there is no network of independent copies. Someone who controls the server could rebuild the whole chain, or add false entries to it. Publish the head hash regularly: a rebuilt chain will not contain it. |
| **Geocoding** | Each report is tied to a coded place: district, upazila, union or village. The server checks the code against your place list. `tools/map.py` writes approved counts as GeoJSON for any map software. | It does not work out coordinates. Points appear only for villages with `lat` and `lon` in your list. |
| **Keyed signatures (HMAC)** | A sign-in cannot be forged without your private key. The server will not start without keys of your own. | A sign-in stays valid for an hour, so a stolen one works until then. |
| **Hashed identifiers** | Withdrawal codes are long random strings, and only their hashes are stored. A leaked database does not reveal them. | Contact details that people choose to give are stored in readable form for your editors. |
| **Bot check and limits** | Cloudflare Turnstile passes that work once, a hidden trap field, and daily limits per person, connection and place. | Turnstile is off until you add its keys. |
| **Private details removed** | Bangladeshi mobile numbers, email addresses and HTML are stripped from what people write. | It can miss unusual formats. Editors must still read every story. |
| **Similar-name hints** | The editor's list flags names that look alike in the same district, which helps with spelling differences. | It never merges anything. |
| **Works on poor connections** | Unsent reports are kept in the browser, and people can send them later. | |

## Run it

You need [Node.js](https://nodejs.org) 22 or later and [uv](https://docs.astral.sh/uv/).

```bash
npm install
python3 tools/new_env.py                              # creates .env with fresh private keys
python3 tools/build_places.py data/places.example.csv # eight real villages in Bagerhat, to try it
npm run build
cd backend
uv run --env-file ../.env --with-requirements requirements.txt uvicorn app:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Open http://127.0.0.1:8000. Put your organisation's name in `src/main.jsx`.

### Your own places

Copy `data/places.example.csv` to `data/places.csv`, fill in your area and run `build_places.py` on it. Each village needs a code of its own: 4 to 80 ASCII letters, digits, `-` or `_` (validated by `build_places.py`, along with optional `lat`/`lon` bounds). Rebuilding removes stale district shards from `public/data/reckoning-1971/villages-bn/`. The national village list is not included; we have not yet confirmed that we may redistribute it.

### Editors

```bash
python3 tools/review.py                                            # what is waiting
python3 tools/review.py approve MLR-... --by "Name" --note "Reason"
python3 tools/review.py reject  MLR-... --by "Name" --note "Reason"
uv run --env-file .env --with-requirements backend/requirements.txt python tools/verify.py
uv run --env-file .env python tools/map.py data/places.csv > map.geojson
```

If a family withdraws a record, `approve` refuses it unless you add `--family-agreed`.

There is no public page of approved names yet. That is the most useful thing to build next.

### Before you go live

1. Set `RECKONING_1971_DESK_EMAIL` in `.env` to an address someone reads.
2. Add Turnstile keys. Google sign-in and email codes are optional.
3. Serve it over HTTPS behind a proxy such as nginx that **overwrites** `X-Real-IP` with the visitor's real address (`proxy_set_header X-Real-IP $remote_addr;`). All limits depend on it. If you use Cloudflare, set up nginx's `real_ip` module first, or every visitor will look like Cloudflare. Never open port 8000 to the internet.
4. Back up `data/private/` and `.env` every day, somewhere else. They hold people's contact details and your keys, so restrict who can read them.
5. Publish the head hash from `tools/verify.py` somewhere you cannot quietly edit, such as a dated public post.
6. Test on a separate copy. Never put invented names in the real database.

## Rules for handling names

The code is the easy part. A wrong name hurts a family.

- **Two sources** before you approve a name: a relative and a neighbour, or a person and a document.
- **Never publish an accusation.** The form has a private note about who was responsible. It is stored unencrypted for editors only, and it is not evidence.
- **Never publish the name of a survivor of sexual violence** without her own clear consent.
- **Ask gently, and stop when asked.** Nobody owes you their memory.
- **Remove a record when the family asks.** Argue later, if at all.
- **Do not call your list official,** and do not present your copy as BDFacts.

## Doing it in your area

One or two people can run the software. The rest is outreach:

- Start with one union. Ask its oldest residents first.
- Go through people others already trust: teachers, imams, temple committees, freedom fighters, librarians.
- Send students in pairs with a paper form. Type it in later.
- Ask district associations abroad to phone their elders at home.
- Read the list back to the village before you approve it.

## What AI may add

None of this is built in yet, and all of it needs a person to check the result:

- turning recorded testimony, including regional speech, into text
- reading old handwritten lists and photographed plaques
- matching one person across lists that spell the name differently

No model can recover a name that nobody was asked about. That part has to happen now.

## For developers

FastAPI and SQLite on the server, React 19 and Vite in the browser, and five standalone Python CLI tools under `tools/`.

```mermaid
flowchart LR
    Browser["Browser (React 19 forms + offline draft queue)"] -->|"POST /multilevel-submit, /takedown, /auth/*"| API["FastAPI (backend/app.py: 256 KB body cap, headers, rate limits)"]
    API -->|"Validate 4-level place + scrub PII + HMAC seal"| DB["SQLite (multilevel_reports, audit_chain, takedown_appeals, private_submitter_contacts)"]
    Places["data/places.csv"] -->|"tools/build_places.py"| JSON["public/data/reckoning-1971 (hierarchy + district shards)"]
    JSON --> Browser
    JSON --> API
    Editor["Editor terminal (tools/review.py)"] -->|"X-Admin-Token (/admin/queue, /admin/adjudicate)"| API
    DB -->|"tools/verify.py (hash chain + content SHA-256)"| Audit["Published head hash"]
    DB -->|"tools/map.py (approved villages only)"| GeoJSON["GeoJSON points"]
```

### Active API routes

`backend/app.py` mounts only the routes required by this self-hosted tool under `/api/1971-roster`:

| Method & Path | Purpose |
|---|---|
| `GET /auth/config` | Public auth capability metadata (desk email, Turnstile/Google/OTP flags; no secrets) |
| `POST /auth/request-otp`, `/auth/verify-otp` | Optional 6-digit single-use email OTP (5-attempt lockout) |
| `POST /auth/verify-google`, `/auth/verify-partner` | Optional Google ID-token or partner custodian code verification |
| `POST /multilevel-submit` | Submit a district, upazila, union, or village report (`pending_review`, returns one-time withdrawal code) |
| `GET /multilevel-summary` | Approved-only, level-separated hierarchical rollup (anti-double-counting) |
| `GET /audit-chain/checkpoint` | Read-only SHA-256 audit chain head hash and verification status |
| `POST /takedown` | Instant withdrawal via secret code, or priority family appeal ticket |
| `GET /admin/queue`, `POST /admin/adjudicate` | Token-gated (`X-Admin-Token`) editor queue and `approve`/`reject`/`suppress` decisions |

### Local verification

Run the full local check (privacy/workflow guard, `ruff` lint, example place build, Python `pytest` suite, Node JS utility tests, and Vite production build):

```bash
bash scripts/verify.sh
```

Or run backend tests directly (requires example places built via `tools/build_places.py`):

```bash
cd backend
uv run --with-requirements requirements.txt --with pytest --with httpx pytest tests
```

Some server code, and the `BDFACTS_` prefix on some settings, come from the larger BDFacts archive; `backend/app.py` lists the routes this tool uses.

### Security

`backend/tests/test_attacks.py` holds the attacks found in a review on 21 December 2026, each now blocked: freezing the server with long text, reusing a Google sign-in from another site, faking an address to escape the limits, guessing email codes in parallel, hiding a changed name, and sending control codes to the editor's terminal. No review finds everything. Please report a problem privately through GitHub's "Report a vulnerability", not in a public issue.

## Licence

Code: [MIT](LICENSE). It covers the code only. The names people give you belong to their families.
