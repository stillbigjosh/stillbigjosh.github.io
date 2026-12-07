import { defineConfig } from "vite";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  base: "/",
  plugins: [
    {
      name: "clean-urls-in-dev",
      configureServer(server) {
        server.middlewares.use((request, _response, next) => {
          const url = new URL(request.url || "/", "http://localhost");

          if (/^\/writeup\/[^/]+\/?$/.test(url.pathname)) {
            request.url = `/writeup/index.html${url.search}`;
          }

          if (/^\/series\/[^/]+\/?$/.test(url.pathname)) {
            request.url = `/series/index.html${url.search}`;
          }

          next();
        });
      },
    },
  ],
  build: {
    rollupOptions: {
      input: {
        main: path.resolve(root, "index.html"),
        writeup: path.resolve(root, "writeup/index.html"),
        series: path.resolve(root, "series/index.html"),
      },
    },
  },
});
