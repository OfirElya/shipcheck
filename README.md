# ShipCheck — Pre-Flight Security & Launch Scanner for AI-Built Apps

Zero-dependency CLI & GitHub Action that audits Lovable, Bolt, Cursor, Replit, and v0 apps in under a second—catching the exact security, database, Stripe webhook, and runaway-AI-cost bugs that break vibe-coded apps in production.

## What It Catches (12 High-Signal Rules)

| Rule | Severity | What It Catches |
| :--- | :--- | :--- |
| `SEC-001` | Critical | Hardcoded Stripe, OpenAI, Anthropic, AWS, GitHub, Slack, or private keys (auto-redacted in reports) |
| `SEC-002` | Critical | Server secrets exposed to browser bundles via `NEXT_PUBLIC_*`, `VITE_*`, or `REACT_APP_*` |
| `SEC-003` | High | Live `.env` files committed in repo or missing `.env` entry in `.gitignore` |
| `DB-001` | Critical | Unauthenticated Firestore write rules (`allow read, write: if true`) |
| `DB-002` | Critical | Supabase/Postgres SQL tables missing `ENABLE ROW LEVEL SECURITY` or open write RLS policies |
| `WH-001` | Critical | Stripe `constructEvent` called on parsed JSON instead of the raw request body (prod HTTP 400 bug) |
| `WH-002` | High | Webhook `POST` routes missing cryptographic signature verification |
| `AUTH-001` | High | Wildcard CORS (`*` / `origin: true`) combined with `credentials: true` |
| `COST-001` | High | Unbounded LLM SDK calls missing `max_tokens` / `maxOutputTokens` caps |
| `HYG-001` | Medium | Hardcoded `http://localhost` URLs without an environment variable fallback |
| `HYG-002` | Medium | Unsanitized `dangerouslySetInnerHTML` / `innerHTML` injection sinks |
| `HYG-003` | Medium | Raw `error.stack` traces leaked inside HTTP JSON responses |

---

## 20-Second Quickstart

```bash
npm install
npm run demo
npm test
```

- `npm run demo` scans `examples/broken-vibe-app/`, prints the color-coded terminal audit, and exports a standalone dark-mode HTML report (`shipcheck-demo-report.html`).

### CLI Usage

```bash
# Terminal audit
node dist/cli.js /path/to/your-app

# Generate a shareable dark-mode HTML audit report
node dist/cli.js /path/to/your-app --format html --out audit-report.html

# Markdown output (for PR comments or client quotes)
node dist/cli.js /path/to/your-app --format markdown

# CI/CD gate (exits 1 if any critical or high issues exist)
node dist/cli.js . --fail-on high
```

---

## GitHub Actions Drop-In

See [`.github/workflows/shipcheck.yml`](.github/workflows/shipcheck.yml) to automatically gate pull requests on `critical` issues and upload an audit report artifact.
