# Mulverse Safe — SaaS Security & Threat Protection Platform

Monorepo mirroring the Orbis architecture (`Bun + Turborepo + Rust Axum + SvelteKit + Tauri v2 + Expo React Native`).

## Architecture
- **`apps/api-rust`**: Clean-architecture Rust backend (`safe-domain`, `safe-app`, `safe-infra`, `safe-entitlements`, `safe-server`, `safe-worker`, `safe-cli`) with Mulverse Ed25519 licensing & OpenAPI export.
- **`apps/web`**: SvelteKit 2 + Svelte 5 + Tailwind v4 web console using `@safe/ui` and `@safe/sdk`.
- **`apps/desktop`**: Native Tauri v2 desktop host for Network & Device Monitoring, Zeek Protocol Analysis, Full Packet Capture, and Threat Hunting / Incident Management.
- **`apps/mobile`**: Expo React Native mobile shield for Scam Message & Notification Analysis, Phishing & Lookalike Domain Detection, QR Scanner, DNS Blocking, Screen-Sharing Monitoring, Ed25519-Signed Rules, SQLCipher Encrypted Storage, Feedback Engine, AI Risk Analysis, and Scam Alert Center.
- **`packages/*`**: Shared packages (`@safe/ui`, `@safe/sdk`, `@safe/icons`, `@safe/i18n`, `@safe/schemas`, `@safe/utils`, `@safe/translation`, `@safe/tsconfig`).
