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
- **`apps/api-rust`**: Clean-architecture Rust backend (`safe-domain`, `safe-app`, `safe-infra`, `safe-entitlements`, `safe-server`, `safe-worker`, `safe-cli`) with PostgreSQL/SQLite migrations, Zero-Knowledge Vault sync, 2-of-3 Digital Legacy, Mulverse Ed25519 licensing, email OTP delivery, and OpenAPI export.
- **`apps/web`**: SvelteKit 2 + Svelte 5 + Tailwind v4 web console using `@safe/ui` and `@safe/sdk`.
- **`apps/desktop`**: Native Tauri v2 desktop host for Network & Device Monitoring, Zeek Protocol Analysis, Full Packet Capture, and Threat Hunting / Incident Management.
- **`apps/mobile`**: Expo React Native mobile shield featuring on-device Scam/Phishing/QR inspection, **Mulverse Pass** (Zero-Knowledge password vault, TOTP 2FA, secret notes, Digital Legacy), VPN server map, and Ed25519-signed protection rules.
- **`packages/*`**: Shared packages (`@safe/ui`, `@safe/sdk`, `@safe/icons`, `@safe/i18n`, `@safe/schemas`, `@safe/tokens`, `@safe/utils`, `@safe/tsconfig`).

