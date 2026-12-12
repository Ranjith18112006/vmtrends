import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const frontendDirectory = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: path.join(frontendDirectory, "public"),
  envDir: frontendDirectory,
  server: {
    port: 5173,
    strictPort: true,
  },
  build: {
    outDir: path.join(frontendDirectory, "dist"),
    emptyOutDir: true,
    rollupOptions: {
      input: {
        index: path.join(frontendDirectory, "public", "index.html"),
        admin: path.join(frontendDirectory, "public", "admin.html"),
        adminReset: path.join(frontendDirectory, "public", "admin-reset.html"),
        reportIssue: path.join(frontendDirectory, "public", "report-issue.html"),
        makeup: path.join(frontendDirectory, "public", "makeup.html"),
        makeupRedirect: path.join(frontendDirectory, "public", "makeup", "index.html"),
      },
    },
  },
});
