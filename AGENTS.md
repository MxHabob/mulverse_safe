# Mulverse Safe Engineering & Antigravity Guide

This repository is a Turborepo monorepo powered by Bun containing the **Mulverse Safe** SaaS security platform.

## Monorepo Architecture
- **`apps/mobile` (`@safe/mobile`)**: React Native application powered by Expo SDK 58, Expo Router, NativeWind, and React Native Reanimated 4.
- **`apps/web` (`@safe/web`)**: SvelteKit interface shared by the browser and desktop app.
- **`apps/desktop` (`@safe/desktop`)**: Native Tauri v2 host for the web build & local security/Zeek/pcap capabilities.
- **`apps/api-rust`**: Clean-architecture backend API server and CLI utility in Rust (`safe-domain`, `safe-app`, `safe-infra`, `safe-entitlements`, `safe-server`, `safe-worker`, `safe-cli`).
- **`packages/*`**: Shared domain SDK (`@safe/sdk`), UI (`@safe/ui`), icons (`@safe/icons`), i18n (`@safe/i18n`), schemas (`@safe/schemas`), and utilities (`@safe/utils`).
