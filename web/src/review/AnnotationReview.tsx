import { useId, useState } from "react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { verdicts } from "../sessionApi";
import type { Annotation, AnnotationInput, Verdict } from "../sessionApi";

function isVerdict(value: string): value is Verdict {
  return verdicts.some((verdict) => verdict === value);
}

export function AnnotationReview({
  annotations,
  onSave,
}: {
  annotations: Annotation[] | null | undefined;
  onSave: (input: AnnotationInput) => Promise<void>;
}) {
  const { t } = useTranslation();
  const titleId = useId();
  const verdictId = useId();
  const [note, setNote] = useState("");
  const [draft, setDraft] = useState<Verdict>();
  const [saving, setSaving] = useState(false);
  const [outcome, setOutcome] = useState<"saved" | "saveError">();
  const last = annotations
    ?.filter(
      (annotation) =>
        annotation.kind === "verdict" && isVerdict(annotation.value),
    )
    .at(-1);
  const verdict =
    draft ?? (last && isVerdict(last.value) ? last.value : "undecided");

  async function submit(
    event: FormEvent<HTMLFormElement>,
    input: AnnotationInput,
  ) {
    event.preventDefault();
    if (saving || !input.value.trim()) return;
    setOutcome(undefined);
    setSaving(true);
    try {
      await onSave(input);
      if (input.kind === "note") setNote("");
      else setDraft(undefined);
      setOutcome("saved");
    } catch {
      setOutcome("saveError");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="review-panel" aria-labelledby={titleId}>
      <h3 id={titleId}>{t("review.annotations")}</h3>
      {annotations === null ? (
        <p role="alert">{t("review.annotationError")}</p>
      ) : annotations ? (
        <>
          <form
            className="review-verdict"
            onSubmit={(event) =>
              void submit(event, { kind: "verdict", value: verdict })
            }
          >
            <label>
              <span id={verdictId}>{t("review.verdict")}</span>
              <select
                aria-labelledby={verdictId}
                disabled={saving}
                value={verdict}
                onChange={(event) => {
                  const value = event.target.value;
                  if (isVerdict(value)) setDraft(value);
                }}
              >
                {verdicts.map((value) => (
                  <option key={value} value={value}>
                    {t(`review.${value}`)}
                  </option>
                ))}
              </select>
            </label>
            <button
              className="button secondary"
              type="submit"
              disabled={saving}
            >
              {t("review.saveVerdict")}
            </button>
          </form>
          <form
            className="review-note"
            onSubmit={(event) =>
              void submit(event, { kind: "note", value: note })
            }
          >
            <label>
              <span>{t("review.note")}</span>
              <textarea
                value={note}
                required
                disabled={saving}
                rows={3}
                onChange={(event) => setNote(event.target.value)}
              />
            </label>
            <button
              className="button primary"
              disabled={saving || !note.trim()}
              type="submit"
            >
              {t("review.saveNote")}
            </button>
          </form>
          {outcome && (
            <p role={outcome === "saved" ? "status" : "alert"}>
              {t(`review.${outcome}`)}
            </p>
          )}
          <div data-review-annotations>
            {annotations.length ? (
              <ul className="review-history">
                {annotations.map((annotation) => (
                  <li key={annotation.id}>
                    <div className="review-history-meta">
                      <strong>
                        {annotation.kind === "note" ||
                        annotation.kind === "verdict"
                          ? t(`review.${annotation.kind}`)
                          : annotation.kind}
                      </strong>
                      {annotation.author && <span>{annotation.author}</span>}
                      <time dateTime={annotation.created_at}>
                        {annotation.created_at}
                      </time>
                    </div>
                    <p>
                      {annotation.kind === "verdict" &&
                      isVerdict(annotation.value)
                        ? t(`review.${annotation.value}`)
                        : annotation.value}
                    </p>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="review-muted">{t("review.noAnnotations")}</p>
            )}
          </div>
        </>
      ) : (
        <p role="status">{t("review.loading")}</p>
      )}
    </section>
  );
}
