# MeridianTMS — Practice Pentest Target

A deliberately vulnerable transportation-management web app for practicing
the tools in *Web Application Pentesting Tools* (TCM Security): Wappalyzer,
ffuf, Nuclei, Burp Suite / Caido + FoxyProxy, DOM Invader, Turbo Intruder,
Postman, jwt_tool, and sqlmap.

It's built to *feel* like a real engagement against a logistics company
("Meridian Freight Logistics") rather than a labeled CTF: realistic
synthetic data, no flags, no `/level1` naming, no banners telling you where
the bugs are. Everything in it — company name, people, shipments, invoices —
is fabricated by a seed script; nothing is a real company or person.

**Only run this against yourself, on a machine/network you control. Do not
expose it to the public internet.**

## Setup

```bash
cd meridian_logistics
pip install -r requirements.txt
python seed_db.py        # creates instance/meridian.db with fake data
python app.py             # http://localhost:5000
```

Seeded login credentials are printed by `seed_db.py` and saved to
`instance/seeded_credentials.txt` (staff + one login per fake customer
company). Re-run `seed_db.py` any time to reset to a clean state.

Staff accounts:
- `admin` / `M3ridianAdmin!2024` (role: admin)
- `dispatch.jramirez` / `Dispatch2024!` (role: dispatcher)
- `dispatch.ktanaka` / `FleetOps#88` (role: dispatcher)

## What's in scope

A normal-looking customer + dispatcher portal: login, dashboard, shipment
search, shipment detail with tracking history and document uploads, invoices,
a loyalty-points feature, and a REST API with an OpenAPI spec and Postman
collection (`/developers`). An admin panel exists but isn't linked from the
UI — you have to find it.

## Vulnerability map

Nothing below is labeled in the app itself — this table is your answer key.

| # | Vulnerability | Where | Tool(s) to use |
|---|---|---|---|
| 1 | **Recon / tech fingerprinting** — verbose `X-Powered-By` header, `/api/internal/health` discloses framework/version/build, `/robots.txt` hints at disallowed paths it shouldn't advertise | every response; `/robots.txt`; `/api/internal/health` | Wappalyzer, Burp/Caido passive scan |
| 2 | **Hidden content discovery** — unlinked admin panel, internal API namespace, old portal reference, upload directories | `/admin-portal-7741/`, `/api/internal/`, `/_old-portal/` (seen in robots.txt but doesn't exist — a decoy), `/uploads/<id>/` | ffuf against the root and against `robots.txt` hints |
| 3 | **Known-CVE / misconfig scan** — exposed OpenAPI spec and Postman collection, verbose server banner, directory listing | `/openapi.json`, `/meridian-api.postman_collection.json`, `/uploads/<id>/` | Nuclei (generic web + exposure templates), manual Burp review |
| 4 | **SQL injection (error-based + UNION-based)** — the shipment search endpoint concatenates the `q` parameter directly into a SQL string across three `LIKE` clauses | `GET /api/shipments/search?q=` | Burp/Caido (intercept + manual), sqlmap: `sqlmap -u "http://localhost:5000/api/shipments/search?q=test" --cookie="mtms_session=<token>"`, or by hand: `q=x' UNION SELECT id,username,password_hash,email,role,customer_id,created_at FROM users-- ` |
| 5 | **JWT forgery — `alg:none` accepted** — the custom session-token verifier (see code comment in `auth.py` referencing a legacy mobile client) accepts unsigned tokens, and separately uses a weak, guessable hardcoded HS256 secret (`MeridianSecretKey2024!`) | the `mtms_session` cookie, checked on every authenticated route | jwt_tool (`python3 jwt_tool.py <token> -X a` for the alg:none attack, or `-C -d wordlist.txt` to crack the HS256 secret), or craft by hand and set the cookie via Burp |
| 6 | **IDOR** — shipment, invoice, and customer records are fetched by sequential integer ID with no check that the record belongs to the logged-in account | `/shipments/<id>`, `/invoices/<id>`, `/api/shipments/<id>`, `/api/customers/<id>` | Burp Repeater / Caido (increment the ID as a low-privileged customer user), Postman |
| 7 | **Stored XSS** — the "add delivery note" field on a shipment is stored and rendered with `|safe` (no escaping) wherever tracking history is shown, including on the dispatcher/staff view | `POST /shipments/<id>/customer-note` | Burp Suite / Caido to craft the payload, DOM Invader on the rendered page afterward |
| 8 | **Reflected/DOM-based issue in Search UI** — the search page writes the typed query into the results banner via `innerHTML` rather than `textContent`, and reads an initial query straight from the URL (`?q=`) | `/search?q=<payload>` | DOM Invader (source: URL search params → sink: `innerHTML`) |
| 9 | **Unrestricted file upload + path traversal** — document upload trusts the raw client-supplied filename (no `secure_filename`, no extension allow-list) for both saving and later serving, so `..` in a filename escapes the per-shipment folder in both directions | `POST /shipments/<id>/documents/upload`, `GET /uploads/<id>/<path:filename>` | Burp Repeater (upload a `.php`/`.html` payload, or a filename like `../../app.py` to read source) |
| 10 | **Race condition on loyalty-point redemption** — balance is read, checked in application code, and only written back after an artificial processing delay, with no atomic update or locking | `POST /api/loyalty/redeem` | Turbo Intruder (race-condition / single-packet attack template) or Caido's equivalent, firing many concurrent requests |
| 11 | **Broken access control on hidden admin panel** — reachable directly without any link from the UI; protected only by the same forgeable session token as #5 | `/admin-portal-7741/` | ffuf to find it, jwt_tool / Burp to forge the admin role claim |

A few of these compound nicely for a fuller exploit chain, e.g.: ffuf finds
`/admin-portal-7741/` → it 403s without an admin token → jwt_tool forges an
`alg:none` admin token → full admin dashboard access with zero credentials.

## API testing

`/developers` links the OpenAPI spec and a ready-made Postman collection.
Import either into Postman; log in once via the `Login` request (or a
browser) so the `mtms_session` cookie is set, then exercise `/api/shipments/*`,
`/api/customers/*`, and `/api/loyalty/*` directly — IDOR and the race
condition are both reachable purely over the API.

## Resetting

```bash
python seed_db.py   # wipes and recreates instance/meridian.db
rm -rf uploads/*     # clears anything uploaded during testing
```

## Notes

- This is a Flask development server (`debug=True`), intentionally not
  production-hardened — that's part of the point.
- All data (company names, people, addresses, shipments, invoices) is
  generated by `Faker` with a fixed seed; nothing here corresponds to a real
  company or person.
- The vulnerabilities are implemented plainly rather than obfuscated, but
  none are announced in the UI — you're expected to find them the way you
  would on a real engagement.
