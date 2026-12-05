import { readFileSync } from "node:fs";

const caseManifest = new URL(
  "../testdata/synth/gallery-cases.json",
  import.meta.url,
);
const countFields = [
  "old_functions",
  "new_functions",
  "matched",
  "changed",
  "added",
  "removed",
  "candidates",
];

export const galleryLocales = {
  en: {
    path: "/gallery/",
    title: "Patch gallery",
    other: "zh-CN",
    language: "English",
    run: "Reproduce locally",
    runIntroduction:
      "Run these commands from the repository root in a POSIX shell after setting up the checkout.",
    expected: "Expected results",
    metric: "Metric",
    count: "Expected count",
    reading:
      "Use `diff.json` for the old and new function counts. In `report.json`, check `summary.by_kind` for relation counts, `summary.changed` for changed relations, and the length of `candidates` for ranked candidates.",
    labels: [
      "Old functions",
      "New functions",
      "Matched relations",
      "Changed relations",
      "Added relations",
      "Removed relations",
      "Ranked candidates",
    ],
  },
  "zh-CN": {
    path: "/zh/gallery/",
    title: "补丁画廊",
    other: "en",
    language: "简体中文",
    run: "本地复现",
    runIntroduction:
      "配置好仓库检出目录后，在仓库根目录用 POSIX shell 运行下列命令。",
    expected: "预期结果",
    metric: "指标",
    count: "预期数量",
    reading:
      "在 `diff.json` 中核对新旧两版函数数。在 `report.json` 中，`summary.by_kind` 是各类关系的数量，`summary.changed` 是变更关系数，`candidates` 的长度是已排序的候选数。",
    labels: [
      "旧版函数数",
      "新版函数数",
      "已匹配关系数",
      "变更关系数",
      "新增关系数",
      "删除关系数",
      "已排序候选数",
    ],
  },
};

export function loadGalleryCases() {
  const cases = JSON.parse(readFileSync(caseManifest, "utf-8"));
  if (!Array.isArray(cases) || cases.length !== 20) {
    throw new Error("Expected exactly 20 gallery cases");
  }
  const ids = new Set();
  for (const entry of cases) {
    if (
      !entry ||
      typeof entry.id !== "string" ||
      !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(entry.id) ||
      ids.has(entry.id)
    ) {
      throw new Error(`Invalid or duplicate gallery case ID: ${entry?.id}`);
    }
    ids.add(entry.id);
    for (const locale of Object.keys(galleryLocales)) {
      for (const key of ["title", "description"]) {
        const text = entry[key]?.[locale];
        if (typeof text !== "string" || !text.trim()) {
          throw new Error(
            `Missing ${locale} ${key} for gallery case ${entry.id}`,
          );
        }
      }
    }
    for (const field of countFields) {
      const count = entry.expected?.[field];
      if (!Number.isSafeInteger(count) || count < 0) {
        throw new Error(`Invalid ${field} count for gallery case ${entry.id}`);
      }
    }
  }
  return cases;
}

export function galleryArticle(entry, locale) {
  const text = galleryLocales[locale];
  const other = galleryLocales[text.other];
  const counts = countFields.map(
    (field, index) => `| ${text.labels[index]} | ${entry.expected[field]} |`,
  );
  return [
    `# ${entry.title[locale]}`,
    "",
    `[${text.title}](${text.path}) · [${other.language}](${other.path}${entry.id})`,
    "",
    entry.description[locale],
    "",
    `## ${text.run}`,
    "",
    text.runIntroduction,
    "",
    "```sh",
    'work="$(mktemp -d "${TMPDIR:-/tmp}/patchlens-gallery.XXXXXXXX")"',
    `uv run --locked --no-sync python testdata/synth/gallery.py ${entry.id} --out "$work"`,
    'uv run --locked --no-sync patchlens diff "$work/old.plx" "$work/new.plx" -o "$work/comparison.pldb" --json > "$work/diff.json"',
    'uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f json -o "$work/report.json"',
    "```",
    "",
    `## ${text.expected}`,
    "",
    text.reading,
    "",
    `| ${text.metric} | ${text.count} |`,
    "| --- | ---: |",
    ...counts,
    "",
  ].join("\n");
}
