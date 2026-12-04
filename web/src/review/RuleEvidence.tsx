import { useId } from "react";
import { useTranslation } from "react-i18next";
import type { CfgFocus } from "../cfg/CfgView";
import type { CfgResponse } from "../cfg/graph";
import { hexRva } from "../cfg/viewport";
import type { Candidate } from "../sessionApi";

function focusFor(
  item: Record<string, unknown>,
  cfg: CfgResponse | null | undefined,
): CfgFocus | undefined {
  if (item.side !== undefined && item.side !== "old" && item.side !== "new")
    return;
  const side = item.side === "old" ? "old" : "new";
  const blocks = cfg?.[side]?.blocks;
  if (!blocks) return;
  const id =
    typeof item.block === "string" || Number.isSafeInteger(item.block)
      ? String(item.block)
      : undefined;
  const rva = typeof item.rva === "number" ? item.rva : undefined;
  const block =
    id !== undefined
      ? blocks.find((block) => block.id === id)
      : rva !== undefined
        ? blocks.find((block) => block.start_rva <= rva && rva < block.end_rva)
        : undefined;
  if (block) return { side, block: block.id };
}

export function RuleEvidence({
  candidate,
  cfg,
  onFocus,
}: {
  candidate: Candidate;
  cfg: CfgResponse | null | undefined;
  onFocus: (focus: CfgFocus) => void;
}) {
  const { t, i18n } = useTranslation();
  const titleId = useId();
  const strength = new Intl.NumberFormat(i18n.language, {
    style: "percent",
    maximumFractionDigits: 1,
  });
  return (
    <section className="review-panel" aria-labelledby={titleId}>
      <h3 id={titleId}>{t("review.evidenceTitle")}</h3>
      {!!candidate.cwe?.length && (
        <p className="review-muted">
          <code>{candidate.cwe.join(", ")}</code>
        </p>
      )}
      {candidate.rules.length ? (
        <ul className="review-rules">
          {candidate.rules.map((rule) => (
            <li key={rule.rule_id}>
              <details>
                <summary>
                  <code>{rule.rule_id}</code>
                  {rule.strength !== undefined && (
                    <span>
                      {t("review.ruleStrength", {
                        strength: strength.format(rule.strength),
                      })}
                    </span>
                  )}
                </summary>
                {rule.evidence?.length ? (
                  <ul className="review-evidence-items">
                    {rule.evidence.map((item, index) => {
                      const focus = focusFor(item, cfg);
                      return (
                        <li key={index}>
                          <dl>
                            {Object.entries(item).map(([key, value]) => (
                              <div key={key}>
                                <dt>
                                  <code>{key}</code>
                                </dt>
                                <dd>
                                  <code>
                                    {(key === "rva" || key.endsWith("_rva")) &&
                                    typeof value === "number"
                                      ? hexRva(value)
                                      : typeof value === "string"
                                        ? value
                                        : JSON.stringify(value)}
                                  </code>
                                </dd>
                              </div>
                            ))}
                          </dl>
                          {focus && (
                            <button
                              className="button secondary"
                              type="button"
                              onClick={() => onFocus(focus)}
                            >
                              {t("review.showBlock", { block: focus.block })}
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                ) : (
                  <p className="review-muted">{t("review.noRuleEvidence")}</p>
                )}
              </details>
            </li>
          ))}
        </ul>
      ) : (
        <p className="review-muted">{t("review.noRules")}</p>
      )}
    </section>
  );
}
