import { createInstance } from "i18next";
import en from "./locales/en.json";
import zhCN from "./locales/zh-CN.json";

export async function createLocale(language: string) {
  const i18n = createInstance();
  await i18n.init({
    lng: language.toLowerCase().split("-")[0] === "zh" ? "zh-CN" : "en",
    fallbackLng: "en",
    resources: {
      en: { translation: en },
      "zh-CN": { translation: zhCN },
    },
    interpolation: { escapeValue: false },
  });
  return i18n;
}
