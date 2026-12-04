import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { candidateName } from "../candidateTable";
import { getCfg } from "../sessionApi";
import type { Candidate } from "../sessionApi";
import type { CfgResponse } from "./graph";

const CfgView = lazy(() => import("./CfgView"));

export function CfgDialog({
  candidate,
  token,
  onClose,
}: {
  candidate: Candidate;
  token: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const dialog = useRef<HTMLDialogElement>(null);
  const [cfg, setCfg] = useState<CfgResponse | null>();
  const matchId = candidate.match_id;

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    const controller = new AbortController();
    element.showModal();
    void getCfg(matchId, token, controller.signal).then(
      (result) => {
        if (!controller.signal.aborted) setCfg(result);
      },
      () => {
        if (!controller.signal.aborted) setCfg(null);
      },
    );
    return () => {
      controller.abort();
      if (element.open) element.close();
    };
  }, [matchId, token]);

  const loading = (
    <p className="cfg-dialog-state" role="status">
      {t("cfg.loading")}
    </p>
  );
  return (
    <dialog
      className="cfg-dialog"
      ref={dialog}
      onClose={onClose}
      aria-label={t("cfg.title")}
    >
      <div className="cfg-dialog-header">
        <h2>
          <code>{candidateName(candidate)}</code>
        </h2>
        <button
          className="button secondary"
          type="button"
          onClick={() => dialog.current?.close()}
        >
          {t("cfg.close")}
        </button>
      </div>
      {cfg === null ? (
        <p role="alert" className="cfg-dialog-state">
          {t("cfg.error")}
        </p>
      ) : cfg ? (
        <Suspense fallback={loading}>
          <CfgView cfg={cfg} />
        </Suspense>
      ) : (
        loading
      )}
    </dialog>
  );
}
