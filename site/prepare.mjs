// Copy the published repository files into src/ before VitePress runs.
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PAGES } from "./pages.mjs";

const site = dirname(fileURLToPath(import.meta.url));
const source = join(site, "src");
rmSync(source, { recursive: true, force: true });
for (const [page, file] of Object.entries(PAGES)) {
  mkdirSync(dirname(join(source, page)), { recursive: true });
  cpSync(join(site, "..", file), join(source, page));
}
