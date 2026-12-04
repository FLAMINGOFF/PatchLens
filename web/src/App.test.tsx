import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { expect, test } from "vitest";
import { App } from "./App";
import { Candidates } from "./Candidates";
import { createLocale } from "./i18n";

test.each([
  ["en-US", "en", "Access token", "Theme", "Dark"],
  ["zh-CN", "zh-CN", "访问令牌", "主题", "深色"],
  ["fr-FR", "en", "Access token", "Theme", "Dark"],
])(
  "renders the shell for browser language %s",
  async (language, locale, tokenLabel, themeLabel, dark) => {
    const i18n = await createLocale(language);
    const html = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <App />
      </I18nextProvider>,
    );

    expect(i18n.language).toBe(locale);
    expect(html).toContain("PatchLens</h1>");
    expect(html).toContain(`<span>${tokenLabel}</span>`);
    expect(html).toContain('<input type="password"');
    expect(html).toContain(`<span id="theme-label">${themeLabel}</span>`);
    expect(html).toContain('<select aria-labelledby="theme-label">');
    expect(html).toContain(`<option value="dark">${dark}</option>`);
  },
);

test("distinguishes a ranked empty session from a session awaiting triage", async () => {
  const i18n = await createLocale("en");
  function render(ranked: boolean) {
    return renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <Candidates candidates={{ ranked, items: [] }} />
      </I18nextProvider>,
    );
  }
  expect(render(false)).toContain("patchlens triage");
  expect(render(true)).toContain("The session contains no ranked candidates.");
});
