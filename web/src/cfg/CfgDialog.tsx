import { lazy, Suspense, useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import { candidateName } from "../candidateTable";
import { noisePercent } from "../noiseRatio";
import type { Candidate, CursorEvent } from "../sessionApi";

const Workspace = lazy(() => import("../review/Workspace"));

export function CfgDialog({
  candidate,
  token,
  cursor,
  onClose,
}: {
  candidate: Candidate;
  token: string;
  cursor?: CursorEvent | null;
  onClose: () => void;
}) {
  const { i18n, t } = useTranslation();
  const dialog = useRef<HTMLDialogElement>(null);
  const noise = noisePercent(candidate.noise_ratio, i18n.language);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    element.showModal();
    return () => {
      if (element.open) element.close();
    };
  }, []);

  const loading = (
    <p className="cfg-dialog-state" role="status">
      {t("review.loading")}
    </p>
  );
  return (
    <dialog
      className="cfg-dialog"
      ref={dialog}
      onClose={onClose}
      aria-label={t("review.title")}
    >
      <div className="cfg-dialog-header">
        <h2>
          <code>{candidateName(candidate)}</code>
        </h2>
        {noise !== undefined && (
          <p className="noise-ratio" title={t("noise.functionExplanation")}>
            {t("noise.label")} <strong>{noise}</strong>
          </p>
        )}
        <button
          className="button secondary"
          type="button"
          onClick={() => dialog.current?.close()}
        >
          {t("cfg.close")}
        </button>
      </div>
      <Suspense fallback={loading}>
        <Workspace candidate={candidate} token={token} cursor={cursor} />
      </Suspense>
    </dialog>
  );
}
