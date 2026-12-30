import adapter from "@sveltejs/adapter-static";
import { sveltekit } from "@sveltejs/kit/vite";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

const tauriDevHost = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [
    tailwindcss(),
    {
      name: "safe-webkit-route-loading",
      enforce: "pre",
      transform(code, id) {
        const nodesStart = "export const nodes = [";
        const cleanId = id.split("?")[0].replace(/\\/g, "/");
        if (
          !/\/\.svelte-kit\/generated\/(?:(?:dev|build)\/)?client(?:-optimized)?\/app\.js$/.test(
            cleanId,
          ) ||
          !code.includes(nodesStart)
        ) {
          return;
        }
        return code
          .replace(
            nodesStart,
            `let routeImportQueue = Promise.resolve();
const loadRouteNode = (load) => {
  let pending;
  return () => {
    if (!/AppleWebKit/.test(navigator.userAgent) || /(?:Chrome|Chromium)\\//.test(navigator.userAgent)) {
      return load();
    }
    if (!pending) {
      pending = routeImportQueue.then(load).catch((error) => {
        pending = undefined;
        throw error;
      });
      routeImportQueue = pending.then(() => {}, () => {});
    }
    return pending;
  };
};
export const nodes = [`,
          )
          .replace(
            /\(\) => import\((['"]\.\/nodes\/\d+['"])\)/g,
            "loadRouteNode(() => import($1))",
          );
      },
    },
    sveltekit({
      adapter: adapter({
        fallback: "index.html",
      }),
    }),
  ],
  clearScreen: false,
  server: {
    port: 4173,
    strictPort: true,
    host: tauriDevHost || "127.0.0.1",
  },
});
