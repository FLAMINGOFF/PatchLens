import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import { CfgView } from "../cfg/CfgView";
import type { CfgFocus, CfgSelection } from "../cfg/CfgView";
import type { CfgResponse } from "../cfg/graph";
import {
  getAnnotations,
  getCfg,
  getInstructions,
  getPseudocode,
  postCursor,
  resolvePseudocode,
  saveAnnotation,
} from "../sessionApi";
import type {
  Annotation,
  AnnotationInput,
  Candidate,
  CursorEvent,
  InstructionRow,
  PseudocodeResponse,
  SidePair,
} from "../sessionApi";
import { AnnotationReview } from "./AnnotationReview";
import { CallNeighborhood } from "./CallNeighborhood";
import { CodeMerge } from "./CodeMerge";
import { cursorFocus } from "./cursor";
import {
  instructionLines,
  instructionText,
  pseudocodeLines,
} from "./linkedLines";
import { RuleEvidence } from "./RuleEvidence";
import "./review.css";

type Load<T> = T | null | undefined;
type Instructions = SidePair<InstructionRow[]>;

function InstructionsPanel({
  data,
  selected,
}: {
  data: Load<Instructions>;
  selected: CfgSelection | null;
}) {
  const { t } = useTranslation();
  const title = useId();
  const oldText = useMemo(() => instructionText(data?.old ?? []), [data?.old]);
  const newText = useMemo(() => instructionText(data?.new ?? []), [data?.new]);
  const oldLines = useMemo(
    () => instructionLines(data?.old ?? [], selected?.old ?? []),
    [data?.old, selected?.old],
  );
  const newLines = useMemo(
    () => instructionLines(data?.new ?? [], selected?.new ?? []),
    [data?.new, selected?.new],
  );

  return (
    <section className="review-panel review-code-panel" aria-labelledby={title}>
      <h3 id={title}>{t("review.instructionTitle")}</h3>
      {data === null ? (
        <p role="alert">{t("review.instructionError")}</p>
      ) : data ? (
        <CodeMerge
          kind="instructions"
          old={{
            text: oldText,
            lines: oldLines,
            status:
              data.old === null
                ? t("cfg.absent")
                : !data.old.length
                  ? t("review.noInstructions")
                  : undefined,
          }}
          newer={{
            text: newText,
            lines: newLines,
            status:
              data.new === null
                ? t("cfg.absent")
                : !data.new.length
                  ? t("review.noInstructions")
                  : undefined,
          }}
        />
      ) : (
        <p role="status">{t("review.loading")}</p>
      )}
    </section>
  );
}

function PseudocodePanel({
  data,
  selected,
  onResolve,
}: {
  data: Load<PseudocodeResponse>;
  selected: CfgSelection | null;
  onResolve: () => Promise<void>;
}) {
  const { t } = useTranslation();
  const title = useId();
  const [resolving, setResolving] = useState(false);
  const [resolveError, setResolveError] = useState(false);
  const oldLines = useMemo(
    () => pseudocodeLines(data?.old?.lines ?? [], selected?.old ?? []),
    [data?.old, selected?.old],
  );
  const newLines = useMemo(
    () => pseudocodeLines(data?.new?.lines ?? [], selected?.new ?? []),
    [data?.new, selected?.new],
  );
  const canResolve =
    data &&
    [data.old, data.new].some(
      (side) =>
        side &&
        (side.status === "unavailable" ||
          (side.status === "ok" && !side.lines?.length)),
    );

  async function resolve() {
    if (resolving) return;
    setResolving(true);
    setResolveError(false);
    try {
      await onResolve();
    } catch {
      setResolveError(true);
    } finally {
      setResolving(false);
    }
  }

  function status(side: PseudocodeResponse["old"]) {
    if (!side) return t("cfg.absent");
    if (side.status !== "ok") return t(`review.code_${side.status}`);
    return side.lines?.length ? undefined : t("review.noMappings");
  }

  return (
    <section className="review-panel review-code-panel" aria-labelledby={title}>
      <div className="review-panel-heading">
        <h3 id={title}>{t("review.pseudocodeTitle")}</h3>
        {canResolve && (
          <button
            type="button"
            className="button secondary"
            disabled={resolving}
            onClick={() => void resolve()}
          >
            {t("review.loadMappings")}
          </button>
        )}
      </div>
      {data === null ? (
        <p role="alert">{t("review.pseudocodeError")}</p>
      ) : data ? (
        <CodeMerge
          kind="pseudocode"
          old={{
            text: data.old?.text ?? "",
            lines: oldLines,
            status: status(data.old),
          }}
          newer={{
            text: data.new?.text ?? "",
            lines: newLines,
            status: status(data.new),
          }}
        />
      ) : (
        <p role="status">{t("review.loading")}</p>
      )}
      {resolving && <p role="status">{t("review.loadingMappings")}</p>}
      {resolveError && <p role="alert">{t("review.resolveError")}</p>}
    </section>
  );
}

export default function ReviewWorkspace({
  candidate,
  token,
  cursor,
}: {
  candidate: Candidate;
  token: string;
  cursor?: CursorEvent | null;
}) {
  const { t } = useTranslation();
  const [cfg, setCfg] = useState<Load<CfgResponse>>();
  const [instructions, setInstructions] = useState<Load<Instructions>>();
  const [pseudocode, setPseudocode] = useState<Load<PseudocodeResponse>>();
  const [annotations, setAnnotations] = useState<Load<Annotation[]>>();
  const [selection, setSelection] = useState<CfgSelection | null>(null);
  const [focus, setFocus] = useState<CfgFocus>();
  const graph = useRef<HTMLDivElement>(null);
  const request = useRef<AbortController>(null);
  const followed = useRef<CfgFocus>(undefined);
  const matchId = candidate.match_id;

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    const { signal } = controller;
    function read<T>(pending: Promise<T>, set: (value: T | null) => void) {
      void pending.then(
        (value) => {
          if (!signal.aborted) set(value);
        },
        () => {
          if (!signal.aborted) set(null);
        },
      );
    }
    read(getCfg(matchId, token, signal), setCfg);
    read(getInstructions(matchId, token, signal), setInstructions);
    read(getPseudocode(matchId, token, signal), setPseudocode);
    read(getAnnotations(matchId, token, signal), setAnnotations);
    return () => controller.abort();
  }, [matchId, token]);

  async function loadMappings() {
    if (!request.current) return;
    const { signal } = request.current;
    const value = await resolvePseudocode(matchId, token, signal);
    if (!signal.aborted) setPseudocode(value);
  }

  async function annotate(input: AnnotationInput) {
    if (!request.current) return;
    const { signal } = request.current;
    const saved = await saveAnnotation(matchId, input, token, signal);
    if (!signal.aborted)
      setAnnotations((current) => [...(current ?? []), saved]);
  }

  useEffect(() => {
    if (!cursor || !cfg) return;
    const target = cursorFocus(cursor, cfg);
    if (target) {
      // The graph selects this block next; do not send that move back.
      followed.current = target;
      setFocus(target);
    }
  }, [cursor, cfg]);

  // Stable, because the graph selects its focus again when this changes.
  const select = useCallback(
    (value: CfgSelection) => {
      setSelection(value);
      const echo = followed.current;
      followed.current = undefined;
      if (echo && value[echo.side].some((block) => block.id === echo.block)) {
        return;
      }
      const oldRva = value.old[0]?.start_rva;
      const newRva = value.new[0]?.start_rva;
      if (!request.current || (oldRva === undefined && newRva === undefined)) {
        return;
      }
      postCursor(
        matchId,
        { old_rva: oldRva, new_rva: newRva },
        token,
        request.current.signal,
      ).catch(() => undefined);
    },
    [matchId, token],
  );

  function focusBlock(value: CfgFocus) {
    setFocus({ ...value });
    graph.current?.scrollIntoView({ block: "nearest" });
  }

  return (
    <div className="review-workspace">
      <div className="review-primary">
        <div className="review-panel review-graph-panel" ref={graph}>
          {cfg === null ? (
            <p role="alert">{t("cfg.error")}</p>
          ) : cfg ? (
            <CfgView cfg={cfg} focus={focus} onSelection={select} />
          ) : (
            <p role="status">{t("cfg.loading")}</p>
          )}
        </div>
        <InstructionsPanel data={instructions} selected={selection} />
        <PseudocodePanel
          data={pseudocode}
          selected={selection}
          onResolve={loadMappings}
        />
      </div>
      <div className="review-secondary">
        <CallNeighborhood matchId={matchId} token={token} />
        <RuleEvidence candidate={candidate} cfg={cfg} onFocus={focusBlock} />
        <AnnotationReview annotations={annotations} onSave={annotate} />
      </div>
    </div>
  );
}
