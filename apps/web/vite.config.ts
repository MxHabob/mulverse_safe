import adapter from "@sveltejs/adapter-static";
import { sveltekit } from "@sveltejs/kit/vite";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

const tauriDevHost = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [
    tailwindcss(),
    sveltekit({
      adapter: adapter({
        fallback: "index.html",
      }),
      alias: {
        "#lib": "src/lib",
      },
    }),
  ],
  clearScreen: false,
  server: {
    port: 4173,
    strictPort: true,
    host: tauriDevHost || false,
  },
});
