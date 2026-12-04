import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { expect, test } from "vitest";
import { App } from "./App";
import { createLocale } from "./i18n";

test.each([
  ["en-US", "en", "Binary patch analysis"],
  ["zh-CN", "zh-CN", "二进制补丁分析"],
  ["fr-FR", "en", "Binary patch analysis"],
])(
  "renders the shell for browser language %s",
  async (language, locale, description) => {
    const i18n = await createLocale(language);
    const html = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <App />
      </I18nextProvider>,
    );

    expect(i18n.language).toBe(locale);
    expect(html).toContain("<h1>PatchLens</h1>");
    expect(html).toContain(`<p>${description}</p>`);
  },
);
