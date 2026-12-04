import { useTranslation } from "react-i18next";

export function App() {
  const { t } = useTranslation();

  return (
    <main>
      <h1>PatchLens</h1>
      <p>{t("description")}</p>
    </main>
  );
}
