import { createRoot } from "react-dom/client";
import type { Root } from "react-dom/client";
import { I18nextProvider } from "react-i18next";
import { CfgView } from "./cfg/CfgView";
import type { CfgResponse } from "./cfg/graph";
import { createLocale } from "./i18n";

async function mountReportGraphs() {
  const i18n = await createLocale(document.documentElement.lang);
  const sections = document.querySelectorAll<HTMLElement>("[data-report-cfg]");
  for (const section of Array.from(sections)) {
    const disclosure = section.closest("details");
    const host = section.querySelector("[data-report-cfg-content]");
    const source = section.querySelector("script[type='application/json']");
    if (!host || !source?.textContent) continue;

    let root: Root | undefined;
    const update = () => {
      if (disclosure && !disclosure.open) {
        root?.unmount();
        root = undefined;
        return;
      }
      if (root) return;
      const cfg: CfgResponse = JSON.parse(source.textContent ?? "");
      root = createRoot(host);
      root.render(
        <I18nextProvider i18n={i18n}>
          <CfgView cfg={cfg} />
        </I18nextProvider>,
      );
    };
    disclosure?.addEventListener("toggle", update);
    update();
  }
}

void mountReportGraphs();
