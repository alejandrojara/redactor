# Homelab Redactor

A **100% offline, zero-dependency, auditable** secret redactor built specifically for self-hosted and homelab configuration files before sharing them with LLMs, forums, or GitHub issues.

> **Selective sanitization, not destructive anonymization.**
> Unlike generic anonymizers that scramble ports, container images, booleans, and file paths, Homelab Redactor preserves technical structure, indentation, and comments while masking only credentials, tokens, private keys, cookies, and your custom private terms.

---

## Key Features

- **5 Formats with Auto-Detection & Manual Override**:
  - **JSON** (Cosmos Cloud exports, `~/.docker/config.json`, automatic UTF-8 BOM stripping, optional A–Z key sorting)
  - **YAML** (Docker Compose preserving comments & indentation, multiline sensitive blocks, multiline PEM keys even under non-sensitive keys, flow mappings `{ DB_PASS: "..." }`, flow sequences `["--api-key", "..."]`, commented lines)
  - **`.env` / INI** (`export KEY=VAL`, quoted values with `#`, commented pairs, multiline PEM keys, embedded JSON strings)
  - **XML** (native `DOMParser` / `XMLSerializer` tailored for OPNsense `config.xml`, including XML comments, CDATA, and `[REDACTED]` placeholders to avoid `&lt;/&gt;` escaping; never degrades malformed XML to `text/html`)
  - **HTTP / Plain Text** (request-line relative query parameters, `Authorization`, `Proxy-Authorization`, `Cookie` / `Set-Cookie` preserving cookie names and attributes, `X-API-Key`, `X-CSRF-Token`, JSON HTTP bodies)
- **3-Layer Detection Engine**:
  1. **Layer 1 (Key Name)**: Detects passwords, secrets, tokens, API keys, WireGuard keys, webhooks, cookies, hashes, exact `"auth"`, suffixes (`_API`, `_PW`, `_PAT`, `_CRED(S)`), and OPNsense tags (`<prv>`, `<otp_seed>`, `<apikeys>`, `<preAuthKey>`, `<item name="...pass...">`). Excludes safe config keys (`NEXTAUTH_URL`, `ENABLE_AUTH`, `ENABLE_API`, `<passwordauth>`, `<prefetchkey>`), Docker Secret file paths (`*_SECRETFILE`, `FILE__*` pointing to `/run/secrets/...`), and URL endpoints under `*_API` keys.
  2. **Layer 2 (Value Signatures & Inline Context)**: URL credentials (`user:pass@`), sensitive query string parameters, HTTP headers & cookies, CLI flags (`--flag=val`, `--flag "val"`, split array pairs), embedded JSON strings (`CONFIG='{"api_key":"..."}'`), PEM/PGP private keys (single-line and multiline), Age/SOPS secret keys, password hashes (bcrypt, apr1, Argon2, `$5$`/`$6$`, Traefik `$$2y$$`), and provider tokens (OpenAI, Anthropic, GitHub, GitLab, Grafana, Hugging Face, Google, AWS, DigitalOcean, npm, Tailscale, Stripe, Slack, SendGrid, Telegram, Discord, JWT).
  3. **Layer 3 (Non-Destructive Entropy Alerts)**: Flags high-entropy strings (≥ 3.9 bits) and pure hex keys (32–128 chars, ≥ 3.25 bits, excluding non-secret hashes like `PYTHON_SHA256` or `org.opencontainers.image.revision`) for one-click **RAM-only session redaction**.
- **Visual Inspection & UX**:
  - **Plain / Highlight / Diff** output inspector (green redacted placeholders, clickable amber high-entropy candidates, line-by-line diff with "Changed only" filter) — zero `innerHTML`.
  - **Optional Correlated Placeholders** (`<REDACTED_1>`, `[REDACTED_1]`) with **strict idempotency** (`redact(redact(x)) === redact(x)`).
  - Optional **Email** and **Public IPv4 / IPv6** redaction (respecting RFC 1918, CGNAT `100.64.0.0/10`, `fe80::`, and Docker `:::3000`).
  - **Protected Fields** (case- and separator-insensitive), **Ignored Literals**, **Export / Import JSON Preferences** (excluding RAM-only session secrets), Drag & Drop with >2 MB / binary (`0x00`) guard, Dark / Light themes, and **EN / ES** language toggle.

---

## Quick Start

### Option 1: Single-File Offline HTML (Maximum Assurance)
1. Download `homelab-redactor.html` from [Releases](https://github.com/alejandrojara/redactor/releases) (or build it locally via `npm run build:singlefile`).
2. Open it directly in your browser (`file://`) — no web server, no internet connection required.
3. Enforces `Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline';`.

### Option 2: GitHub Pages
Use the hosted static web app built with strict `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self';` (no `'unsafe-inline'`). All processing runs 100% locally in your browser.

---

## Development, Testing & Building

Requires **Node.js ≥ 20** and **zero `npm install` steps** (zero runtime dependencies and zero devDependencies).

```bash
# Run full test suite (rules, parsers, 5 golden fixtures, highlighter, build & CSP checks)
npm test

# Build standalone single-file offline HTML -> dist/homelab-redactor.html
npm run build:singlefile

# Build strict-CSP GitHub Pages bundle -> dist/pages/
npm run build:pages

# Build both targets and run all tests
npm run check
```

### Project Structure

```text
├── src/
│   ├── rules/          # Declarative rule registry & key/IP/entropy classifiers
│   ├── engine/         # Layer 1-3 orchestrator, inline engine, format auto-detection
│   ├── parsers/        # Dedicated JSON, YAML, .env/INI, XML, and HTTP/text parsers
│   └── ui/             # HTML template, Vanilla CSS, EN/ES i18n, Highlight/Diff inspector
├── scripts/            # Zero-dependency ESM bundler for single-file HTML and GitHub Pages
├── test/               # Native node --test suite, zero-dep XML test DOM, 5 golden fixtures
└── .github/workflows/  # CI verification, GitHub Pages deployment, and Release packaging
```

### Adding or Updating Rules

1. Add or update rules declaratively in [`src/rules/registry.js`](src/rules/registry.js) (including `id`, `category`, `priority`, and documented `falsePositives`).
2. Add anonymized positive and false-positive test cases to `test/fixtures/` or `test/parsers.test.js`.
3. Run `npm run check` to verify zero secret leaks, zero false positives, strict idempotency in normal and correlated modes, and clean single-file / Pages builds.

---

## Disclaimer & License

> **Preventive tool only:** Heuristic redaction cannot guarantee 100% detection of every secret format. Always inspect the Highlight/Diff view and audit tables before sharing files, and immediately rotate any credential that may have been exposed.

See [SECURITY.md](SECURITY.md) for the security model and [LICENSE](LICENSE) (MIT).
