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
