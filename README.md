<p align="center">
  <img src="./logo.svg" alt="Mulverse Safe" width="112" />
</p>

<h1 align="center">Mulverse Safe</h1>

<p align="center">
  Unified Cybersecurity &amp; Zero-Knowledge Threat Protection Platform
</p>

---

Monorepo powered by `Bun + Turborepo + Rust Axum + SvelteKit + Tauri v2 + Expo React Native`.

## Architecture
- **`apps/api-rust`**: Clean-architecture Rust backend (`safe-domain`, `safe-app`, `safe-infra`, `safe-crypto`, `safe-entitlements`, `safe-server`, `safe-worker`, `safe-cli`, `safe-agent`) with PostgreSQL/SQLite migrations, Zero-Knowledge Vault sync, 2-of-3 Digital Legacy, MS-PQV v1 (MQG1) hybrid licensing, email OTP delivery, and OpenAPI export.
- **`apps/web`**: SvelteKit 3.5 + Svelte 5 + Tailwind v4 web console using `@safe/ui` and `@safe/sdk`.
- **`apps/desktop`**: Native Tauri v2 desktop host for Network & Device Monitoring, Zeek Protocol Analysis, Full Packet Capture, and Threat Hunting / Incident Management.
- **`apps/mobile`**: Expo React Native mobile shield featuring on-device Scam/Phishing/QR inspection, **Mulverse Pass** (Zero-Knowledge password vault, TOTP 2FA, secret notes, Digital Legacy), on-device Local DNS Shield (Android), and MS-PQV v1 (MQG1) signed protection rules.
- **`packages/*`**: Shared packages (`@safe/ui`, `@safe/sdk`, `@safe/icons`, `@safe/i18n`, `@safe/schemas`, `@safe/tokens`, `@safe/utils`, `@safe/tsconfig`, and `packages/ms-pqv` / `@mulverse/ms-pqv`).

