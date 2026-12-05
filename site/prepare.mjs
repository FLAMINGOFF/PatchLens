// Copy the published repository files into src/ before VitePress runs.
import {
  appendFileSync,
  cpSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  galleryArticle,
  galleryLocales,
  loadGalleryCases,
} from "./gallery.mjs";
import { PAGES } from "./pages.mjs";

const site = dirname(fileURLToPath(import.meta.url));
const source = join(site, "src");
const cases = loadGalleryCases();
rmSync(source, { recursive: true, force: true });
for (const [page, file] of Object.entries(PAGES)) {
  mkdirSync(dirname(join(source, page)), { recursive: true });
  cpSync(join(site, "..", file), join(source, page));
}

for (const [locale, { path }] of Object.entries(galleryLocales)) {
  const directory = join(source, path.slice(1));
  const links = cases.map(
    (entry) => `- [${entry.title[locale]}](${path}${entry.id})`,
  );
  appendFileSync(
    join(directory, "index.md"),
    `\n${links.join("\n")}\n`,
    "utf-8",
  );
  for (const entry of cases) {
    writeFileSync(
      join(directory, `${entry.id}.md`),
      galleryArticle(entry, locale),
      "utf-8",
    );
  }
}
