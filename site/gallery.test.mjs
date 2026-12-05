import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import { loadGalleryCases } from "./gallery.mjs";

const dist = new URL("./.vitepress/dist/", import.meta.url);
const base = process.env.PATCHLENS_SITE_BASE ?? "/PatchLens/";
const cases = loadGalleryCases();
const locales = [
  {
    lang: "en",
    prefix: "",
    other: "zh/",
    reproduce: "Reproduce locally",
    expected: "Expected results",
  },
  {
    lang: "zh-CN",
    prefix: "zh/",
    other: "",
    reproduce: "本地复现",
    expected: "预期结果",
  },
];

function page(path, lang) {
  const html = readFileSync(new URL(path, dist), "utf-8");
  assert.ok(html.includes(`lang="${lang}"`), `${path} uses ${lang}`);
  return html;
}

function textContent(html) {
  return html
    .replace(/<[^>]*>/g, "")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function link(html, route) {
  assert.ok(html.includes(`href="${base}${route}"`), `link to /${route}`);
}

for (const { lang, prefix, other, reproduce, expected } of locales) {
  test(`${lang} guide publishes its six pages and links to the gallery`, () => {
    const guide = `${prefix}guide/`;
    const index = page(`${guide}index.html`, lang);
    link(index, `${other}guide/`);
    link(index, `${prefix}gallery/`);
    for (const slug of [
      "installation",
      "tutorial",
      "rules",
      "plugins",
      "formats",
    ]) {
      link(index, guide + slug);
      page(`${guide}${slug}.html`, lang);
    }
  });

  test(`${lang} gallery publishes exactly 20 reproducible articles`, () => {
    const gallery = `${prefix}gallery/`;
    const filenames = readdirSync(new URL(gallery, dist)).sort();
    assert.equal(cases.length, 20);
    assert.deepEqual(
      filenames,
      ["index.html", ...cases.map(({ id }) => `${id}.html`)].sort(),
    );
    const index = page(`${gallery}index.html`, lang);
    for (const { id, title, description, expected: counts } of cases) {
      link(index, gallery + id);
      const html = page(`${gallery}${id}.html`, lang);
      const body = textContent(html);
      const titleBlock = textContent(
        html.match(/<h1\b[^>]*>[\s\S]*?<\/h1>/)?.[0] ?? "",
      );
      assert.ok(titleBlock.includes(title[lang]), `${id} localized title`);
      assert.ok(
        body.includes(description[lang]),
        `${id} localized observation`,
      );
      assert.ok(body.includes(reproduce), `${id} localized replay section`);
      assert.ok(body.includes(expected), `${id} localized expectation section`);
      link(html, gallery);
      link(html, `${other}gallery/${id}`);

      const run = textContent(
        html.match(/<pre\b[^>]*>[\s\S]*?<\/pre>/)?.[0] ?? "",
      );
      assert.ok(
        run.includes(
          `uv run --locked --no-sync python testdata/synth/gallery.py ${id} --out "$work"`,
        ),
        id,
      );
      assert.ok(
        run.includes(
          'patchlens diff "$work/old.plx" "$work/new.plx" -o "$work/comparison.pldb" --json',
        ),
        id,
      );
      assert.ok(
        run.includes(
          'patchlens report "$work/comparison.pldb" -f json -o "$work/report.json"',
        ),
        id,
      );

      const table = html.match(/<tbody>([\s\S]*?)<\/tbody>/)?.[1] ?? "";
      const actualCounts = Array.from(
        table.matchAll(/<tr><td[^>]*>[^<]+<\/td><td[^>]*>(\d+)<\/td><\/tr>/g),
        ([, n]) => Number(n),
      );
      assert.deepEqual(
        actualCounts,
        [
          counts.old_functions,
          counts.new_functions,
          counts.matched,
          counts.changed,
          counts.added,
          counts.removed,
          counts.candidates,
        ],
        `${id} expected counts`,
      );
    }
  });
}
