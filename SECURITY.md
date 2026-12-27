# Security & Authorized Modeling Policy

## Scope

**BlastPath** is a **defensive Purple-Team attack-graph modeling and remediation optimization tool** crafted by **Trueamin**. It operates strictly on abstract JSON graph topologies — it performs **no active network scanning, no exploitation, no credential access, and no outbound connections**.

## Hardening Controls

- **Loopback-only binding:** The interactive War-Room server binds exclusively to `127.0.0.1:8096` by default.
- **Upload bounds & schema validation:** Custom JSON topologies uploaded via `/api/import` are capped at `2 MB` (`MAX_JSON_BYTES`), `120` nodes, and `400` edges, with strict type/range clamping and zero `eval()` or `pickle`.
- **HTTP security headers:** `Content-Security-Policy` (`default-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Path-traversal guard:** Static asset resolution enforces canonical confinement inside `web/`.
- **Parameterized SQLite3:** All snapshot persistence uses parameterized queries in WAL mode with graceful fallback.

## Reporting Issues

Report defects or parser edge cases privately via GitHub Security Advisories.
