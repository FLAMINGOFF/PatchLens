import { existsSync } from "node:fs";
import { posix } from "node:path";
import type MarkdownIt from "markdown-it";
import { defineConfig } from "vitepress";

import { galleryLocales, loadGalleryCases } from "../gallery.mjs";
import { PAGES } from "../pages.mjs";

const REPOSITORY = "https://github.com/FLAMINGOFF/PatchLens";
const DESIGN = `${REPOSITORY}/blob/main/docs/design/patchlens-design.md`;
const CHECKOUT = new URL("../../", import.meta.url);
// Site routes by repository path, for links between published files.
const ROUTES = Object.fromEntries(
  Object.entries(PAGES).map(([page, file]) => [file, route(page)]),
);

function route(page: string): string {
  return "/" + page.replace(/(^|\/)index\.md$/, "$1").replace(/\.md$/, "");
}

// Links between rendered files go to their routes. Any other relative link
// points at the file on GitHub. Verify those paths for guides and gallery indexes.
function repositoryLinks(md: MarkdownIt): void {
  md.core.ruler.push("patchlens_repository_links", (state) => {
    const source = PAGES[state.env.relativePath as keyof typeof PAGES];
    if (!source) {
      return;
    }
    for (const block of state.tokens) {
      for (const token of block.children ?? []) {
        const href = token.type === "link_open" ? token.attrGet("href") : null;
        if (!href || /^([a-z][a-z0-9+.-]*:|#|\/)/i.test(href)) {
          continue;
        }
        const [path, hash = ""] = href.split(/#(.*)/s, 2);
        const target = posix.normalize(posix.join(posix.dirname(source), path));
        const anchor = hash ? `#${hash}` : "";
        if (target in ROUTES) {
          token.attrSet("href", ROUTES[target] + anchor);
        } else {
          const checked = source.startsWith("docs/guide/") || source.startsWith("site/gallery/");
          const destination = new URL(target, CHECKOUT);
          if (checked && (!destination.href.startsWith(CHECKOUT.href) || !existsSync(destination))) {
            throw new Error(`Broken repository link in ${source}: ${href}`);
          }
          const kind = path === "" || path.endsWith("/") ? "tree" : "blob";
          token.attrSet("href", `${REPOSITORY}/${kind}/main/${target}${anchor}`);
        }
      }
    }
  });
}

const cases = loadGalleryCases() as Array<{
  id: string;
  title: Record<"en" | "zh-CN", string>;
}>;
const guidePages = ["", "installation", "tutorial", "rules", "plugins", "formats"];

function sidebar(locale: "en" | "zh-CN", labels: string[]) {
  const guide = locale === "en" ? "/guide/" : "/zh/guide/";
  const gallery = galleryLocales[locale];
  return {
    [guide]: [
      {
        text: labels[0],
        items: guidePages.map((page, index) => ({ text: labels[index], link: guide + page })),
      },
    ],
    [gallery.path]: [
      {
        text: gallery.title,
        items: [
          { text: gallery.title, link: gallery.path },
          ...cases.map((entry) => ({ text: entry.title[locale], link: gallery.path + entry.id })),
        ],
      },
    ],
  };
}

const resultsLink = { text: "Nightly results", link: "/bench-results/", target: "_self" };

export default defineConfig({
  title: "PatchLens",
  description: "Binary patch diffing and triage",
  // GitHub Pages serves the project site under the repository name.
  base: process.env.PATCHLENS_SITE_BASE ?? "/PatchLens/",
  srcDir: "src",
  cleanUrls: true,
  lastUpdated: false,
  // The nightly benchmark pages are copied in after the build.
  ignoreDeadLinks: [/^\/bench-results\//],
  markdown: { config: repositoryLinks },
  locales: {
    root: {
      label: "English",
      lang: "en",
      themeConfig: {
        nav: [
          { text: "Guide", link: "/guide/" },
          { text: "Patch gallery", link: "/gallery/" },
          { text: "Benchmarks", link: "/benchmarks/" },
          resultsLink,
          { text: "Design (Chinese)", link: DESIGN },
        ],
        sidebar: sidebar("en", ["Guide", "Installation", "Tutorial", "Rules", "Plugins", "File formats"]),
      },
    },
    zh: {
      label: "简体中文",
      lang: "zh-CN",
      description: "二进制补丁对比与研判",
      themeConfig: {
        nav: [
          { text: "指南", link: "/zh/guide/" },
          { text: "补丁画廊", link: "/zh/gallery/" },
          { text: "基准测试", link: "/benchmarks/" },
          { ...resultsLink, text: "夜间结果" },
          { text: "设计文档", link: DESIGN },
        ],
        sidebar: sidebar("zh-CN", ["指南", "安装", "教程", "规则", "插件", "文件格式"]),
        outline: { label: "本页目录" },
        docFooter: { prev: "上一页", next: "下一页" },
        returnToTopLabel: "回到顶部",
        sidebarMenuLabel: "菜单",
        darkModeSwitchLabel: "主题",
        langMenuLabel: "切换语言",
      },
    },
  },
  themeConfig: {
    // Bilingual pages exist once, so the language menu opens each home page.
    i18nRouting: false,
    outline: [2, 3],
    socialLinks: [{ icon: "github", link: REPOSITORY }],
    search: { provider: "local" },
  },
});
