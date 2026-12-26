# Harchive

Persistent, scoped browser-network recording with retrospective export filters.

## Install

Requires Python 3.11+ and uv. Tested targets are Windows and Linux.

```sh
git clone https://github.com/gabrielzv1233/Harchive.git
cd Harchive
uv sync
uv run playwright install chromium
```

## Record

Copy `.env.example` to `.env` for local configuration (`.env` is gitignored; existing environment variables and CLI flags take precedence):

```dotenv
HARCHIVE_MODE=talon
TALON_USERNAME=
TALON_PASSWORD=
```

In Talon mode (`HARCHIVE_MODE=talon`, or default when no non-Talon URL/domain is specified), run:

```sh
uv run harchive record
```

Harchive loads `.env`, prompts for a capture name if `--name` is not supplied, launches the persistent Chromium profile (`Talon` by default), verifies any existing Talon session via `/d2l/api/lp/1.0/users/whoami`, and automatically reauthenticates via Playwright's browser-context HTTP client (`/d2l/loginh/` → `/d2l/lp/auth/login/login.d2l`) only when needed. Authentication shares cookies directly with Chromium, enforces same-origin redirects, never starts recording until authentication is verified, and never records or exports authentication requests or credentials. Once authenticated, Harchive navigates to Talon and begins recording immediately without requiring another Enter press.

Use `--manual-login` in Talon mode if you want to sign in manually instead of using automatic authentication.

For other websites, use generic mode (`HARCHIVE_MODE=generic` or `--mode generic`) with configurable domains and URLs:

```sh
uv run harchive record --mode generic --name "Site research" --domains example.org --url https://example.org --browser-profile Example
```

In generic mode, `--domains` (or `HARCHIVE_DOMAINS`) is required, automatic Talon login is disabled, and recording starts after you sign in manually and press Enter in the terminal. `HARCHIVE_DOMAINS`, `HARCHIVE_URL`, `HARCHIVE_BROWSER_PROFILE`, and `HARCHIVE_MODE` can all be set in `.env` or overridden via CLI flags (`--domains`, `--url`, `--browser-profile`, `--mode`). Legacy `HARCHIVE_USERNAME` and `HARCHIVE_PASSWORD` remain supported as Talon credential fallbacks.

Browse normally, then press Enter again to stop and flush completed requests. Wait for important downloads or requests to finish before stopping. The browser profile persists locally so subsequent sessions can reuse login state. Use `--channel chrome` to launch installed Chrome with a separate profile instead of bundled Chromium. Multiple domains can be comma-separated, with optional `*.example.org` subdomain patterns (the wildcard does not match the apex). No capture before explicit start; common authentication URLs are excluded. Captures are scoped to chosen hosts; do not record untrusted or unauthorized sessions.

Default body cap is 16 MiB per response, configurable via `--max-body-mb`. Capture failures and over-limit responses are marked or counted; this is not guaranteed lossless, and Playwright may not expose attachment downloads, streaming bodies, or responses lost during navigation. Default capture includes all resource types within the allowed domains. Optional `--include-post-data` records bounded JSON/form request data with heuristic sensitive-key redaction; raw multipart and arbitrary payloads are not recorded.

## Manage / export

In a separate terminal:

```sh
uv run harchive serve
```

Open http://127.0.0.1:8765. Choose a capture and a saved export profile, edit filters, preview matching requests, then export ZIP of standalone HAR files. Capture and export profiles are distinct from persistent browser profiles. The built-in Research profile prioritizes documents, XHR/fetch, images and common downloadable files. Everything includes every stored request. Custom profiles are persisted and can be reused across captures.

No HAR is generated during recording. SQLite WAL allows readers during recording; a single batched writer stores request metadata and SHA-256-deduplicated zlib-compressed bodies. Export reads a database snapshot, decompresses only matched bodies, and produces separate valid HAR 1.2 parts within the requested serialized-size limit. An individual record too large to fit loses its body in that export only; the original stays in the database. The HAR includes explicit body-state metadata. Bodies may be decoded by the browser rather than original wire bytes.

CLI alternatives:

```sh
uv run harchive captures
uv run harchive profiles
uv run harchive save-profile "My filters" filters.json
uv run harchive export CAPTURE_ID --profile Research --output ./exports
```

Use an empty output directory for a new export, or choose a different folder to avoid overwrites.

## Export filters

Example profile:

```json
{
  "include": [
    {"domain": "talon.kirkwood.edu", "resource_type": {"in": ["document", "xhr", "fetch"]}},
    {"mime": {"prefix": "image/"}, "size": {"<=": 2000000}},
    {"mime": "application/pdf"}
  ],
  "exclude": [
    {"url": {"contains": "/analytics/"}},
    {"resource_type": "stylesheet"}
  ],
  "include_bodies": true,
  "max_part_mb": 20
}
```

Include groups are ORed together; fields within a group are ANDed. Exclude groups remove matching entries. Empty includes match all. Fields: domain, url, method, resource_type, status, mime, size, body_state. Operators: =, ==, !=, in; numeric fields support >, >=, <, <=; text fields support prefix, contains and glob. Missing sizes do not satisfy numeric comparisons. Filter SQL is parameterized and field names/operators are allowlisted. max_part_mb is a MiB limit between 1 and 100.

## HTTP API / authentication

Localhost access is unauthenticated by default. To enable JWT, set a private random `HARCHIVE_JWT_SECRET` (minimum 32 bytes). For example, generate with:

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

PowerShell: `$env:HARCHIVE_JWT_SECRET = 'YOUR_SECRET'`

Bash: `export HARCHIVE_JWT_SECRET='YOUR_SECRET'`

```sh
uv run harchive token --hours 12
uv run harchive serve
```

Paste the generated bearer JWT into the UI, or use `Authorization: Bearer TOKEN` for API calls. Tokens use HS256, fixed issuer/audience and expiration. No automatic external identity provider integration. Non-loopback binds require JWT and should be placed behind a TLS reverse proxy; specify exact allowed hosts with `--allowed-hosts`. All token holders can access all stored captures and profiles. No multi-user isolation or revocation other than expiry/secret rotation. Waitress serves the UI/API; the recorder is a separate CLI process.

- GET /api/captures
- GET /api/profiles
- PUT /api/profiles/{name} with profile JSON
- DELETE /api/profiles/{name}
- POST /api/captures/{id}/preview with {"profile":"Research"} or {"settings":{...},"limit":100,"after":0}
- POST /api/captures/{id}/export with {"profile":"Research"} or {"settings":{...}} (ZIP)

## Privacy and limitations

The database and persistent browser profiles are private local files, under ~/.harchive by default. Change via `HARCHIVE_DATA` or global `--data`. Browser profiles may contain live session tokens. Never upload them, database files or raw captures to a repository. Request/response headers are allowlisted and common sensitive URL query parameters are redacted; response bodies are intentionally retained as evidence and can still contain credentials, personal information or embedded session tokens. This is **not** a comprehensive sanitizer. Review exports before sharing, especially HTML, JSON and request bodies. Do not publish the recorder on the public Internet without properly securing it. Database compression is not encryption.

The initial version does not yet include full graphical filter construction, capture start/stop from the UI, HAR imports, database retention/deletion, or complete handling of browser-initiated downloads. The local browser flow and performance under heavy real-world navigation still need live verification.

## Tests

```sh
uv run python -m unittest discover -s tests -v
```

CI runs synthetic tests on Windows/Linux. No live credentials or websites are used.
