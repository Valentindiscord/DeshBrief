# DeshBrief v2 — multilingual newsroom

A Render-ready Node.js/Express newsroom foundation with PostgreSQL, an editorial homepage, article pages, a protected admin CMS, and an Azure AI Translator integration.

## Local setup
1. Install Node.js 20+ and PostgreSQL.
2. Copy `.env.example` to `.env` and fill in `DATABASE_URL`, `ADMIN_EMAIL`, a bcrypt `ADMIN_PASSWORD_HASH` (recommended), and a long random `SESSION_SECRET`. Generate a hash after npm install with: node -e "console.log(require('bcryptjs').hashSync('your-long-password', 12))". Use `ADMIN_PASSWORD_HASH`; do not store a plaintext admin password in Render.
3. Run `npm install` and `npm start`.
4. Open `http://localhost:3000`; admin is at `/admin`.

The server creates the `articles` table automatically. It does not create a default admin account: configure credentials through environment variables.

## Render deployment
1. Push this folder to a new GitHub repository.
2. Create a Render PostgreSQL database.
3. Create a Render Web Service connected to the repository.
4. Build command: `npm install`; start command: `npm start`; health check: `/health`.
5. Add environment variables: `DATABASE_URL` (Render internal database URL), `ADMIN_EMAIL`, `ADMIN_PASSWORD_HASH` (recommended bcrypt hash), `SESSION_SECRET` (generate a long random value), and Azure Translator values: `AZURE_TRANSLATOR_KEY`, `AZURE_TRANSLATOR_REGION=centralindia`, and `AZURE_TRANSLATOR_ENDPOINT=https://api.cognitive.microsofttranslator.com/`.
6. Deploy, then visit `/admin`.

Use a paid persistent PostgreSQL instance for production. Do not store article data in local JSON files or rely on the web service filesystem.

## Included
- Responsive homepage listing all published articles, canonical category navigation, and dedicated category feeds\n- Weather page with city search, current conditions and a seven-day forecast via Open-Meteo\n- About, Contact and Privacy pages linked from the site footer\n- Automatic IndexNow notifications for newly published and updated articles, plus deleted article URLs
- Published article feed and article detail pages
- Admin login, create/edit/publish/draft/delete article workflows
- PostgreSQL schema initialization
- Signed, HttpOnly admin session cookie
- Azure AI Translator integration with per-article batch translation saving title, summary and body in 11 regional languages; translations are marked unreviewed
- Health endpoint
- Dynamic `/sitemap.xml` listing the homepage and published articles only, plus a `robots.txt` sitemap reference

## Important before public launch
This is a functional foundation, not a fully audited publishing platform. Before public launch, add a shared rate-limit store for multi-instance deployments, a full CSRF strategy, audit logs, backups, external image storage, consent/privacy pages, editorial review workflow, and independent security testing. Current login supports bcrypt hashes and has basic same-origin checks and in-process rate limits; this is not a substitute for a security audit. Translation calls incur provider charges. Articles shown in the demo are clearly labelled sample content, not live reporting.


## DeshBrief Markets (EODHD API)

The `/markets` dashboard uses EODHD server-side APIs. Configure `EODHD_API_TOKEN` in Render; never place the token in browser code. Optional index ticker overrides: `EODHD_NIFTY_SYMBOL`, `EODHD_SENSEX_SYMBOL`, `EODHD_SP500_SYMBOL`, `EODHD_NASDAQ_SYMBOL`, and `EODHD_DOW_SYMBOL`. The default symbols should be checked against the instrument coverage in your EODHD account before production use.

The dashboard includes index quotes, NSE screener gainers/losers/volume, sector averages, browser-local watchlists, IPO calendar, dividends/splits, and monthly history. NSE delivery-percentage data is explicitly marked unavailable because the selected EODHD endpoints do not document that metric; do not display invented delivery values. Calendar, screener, intraday and exchange datasets depend on subscription entitlements. For all requested modules, compare the EODHD All-in-One plan and confirm India/NSE coverage and commercial redistribution rights with EODHD before subscribing or publishing data. EODHD data may be delayed and is informational only.


### EODHD setup checklist
1. Create an EODHD account and obtain an API token from its dashboard: https://eodhd.com/register.
2. Before buying a plan, confirm that the account covers NSE listings, the NIFTY/SENSEX index symbols you intend to use, screener data, and the IPO/corporate-action calendar endpoints. EODHD notes that coverage differs by API and market.
3. Add `EODHD_API_TOKEN` as a secret environment variable in Render. Do not add it to frontend files or commit it to GitHub.
4. Verify the index symbols using EODHD's Search API and set the optional `EODHD_*_SYMBOL` overrides if their codes differ.
5. Because DeshBrief is a public publication, obtain written confirmation of commercial display/redistribution rights from EODHD. Its published personal plans are not automatically commercial redistribution licences.

The EODHD pricing page currently lists its personal All-in-One plan at USD 99.99/month, and separately links to commercial/B2B plans. Pricing and entitlements can change; confirm current terms before subscribing.


## Final UI repair notes (December 2026)

- Article metadata, reading time, Google Add to favorites, Share and Copy Link are aligned in a responsive header row.
- The NDTV-inspired Quick Read card is restored, expanded by default, and requests its summary from `/api/articles/:slug/quick-read`.
- The Quick Read endpoint uses `GEMINI_API_KEY` and optional `GEMINI_MODEL` (default: `gemini-2.5-flash`). Gemini quota exhaustion must be resolved in Google AI Studio; the UI now displays a clear quota message.
- A scrolling Market Watch strip is available on public pages. It uses DeshBrief's `/api/markets/overview` data and falls back to TradingView's ticker widget if the API is unavailable.
- Markets navigation uses the full DeshBrief category navigation. LinkedIn is included in public-page footer links.

Render environment variables:
- `GEMINI_API_KEY` (required for AI Quick Read)
- `GEMINI_MODEL` (optional; default `gemini-2.5-flash`)
- `EODHD_API_TOKEN` (required for EODHD market data)
