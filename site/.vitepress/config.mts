import { posix } from "node:path";
import type MarkdownIt from "markdown-it";
import { defineConfig } from "vitepress";

import { PAGES } from "../pages.mjs";

const REPOSITORY = "https://github.com/FLAMINGOFF/PatchLens";
const DESIGN = `${REPOSITORY}/blob/main/docs/design/patchlens-design.md`;
// Site routes by repository path, for links between published files.
const ROUTES = Object.fromEntries(
  Object.entries(PAGES).map(([page, file]) => [file, route(page)]),
);

function route(page: string): string {
  return "/" + page.replace(/(^|\/)index\.md$/, "$1").replace(/\.md$/, "");
}

// Links between rendered files go to their routes. Any other relative link
// points at the file on GitHub, so nothing on the site is a dead link.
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
          const kind = path === "" || path.endsWith("/") ? "tree" : "blob";
          token.attrSet("href", `${REPOSITORY}/${kind}/main/${target}${anchor}`);
        }
      }
    }
  });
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
          { text: "Benchmarks", link: "/benchmarks/" },
          resultsLink,
          { text: "Design (Chinese)", link: DESIGN },
        ],
      },
    },
    zh: {
      label: "简体中文",
      lang: "zh-CN",
      description: "二进制补丁对比与研判",
      themeConfig: {
        nav: [
          { text: "基准测试", link: "/benchmarks/" },
          { ...resultsLink, text: "夜间结果" },
          { text: "设计文档", link: DESIGN },
        ],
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
