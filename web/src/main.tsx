import { createRoot } from "react-dom/client";
import { I18nextProvider } from "react-i18next";
import { App } from "./App";
import { createLocale } from "./i18n";
import { readPreference } from "./preferences";
import "./app.css";

async function renderApp() {
  const root = document.getElementById("root");
  if (!root) {
    throw new Error("Missing application root");
  }

  const i18n = await createLocale(
    readPreference("language", ["en", "zh-CN"]) ?? navigator.language,
  );
  document.documentElement.lang = i18n.language;
  createRoot(root).render(
    <I18nextProvider i18n={i18n}>
      <App />
    </I18nextProvider>,
  );
}

void renderApp();
