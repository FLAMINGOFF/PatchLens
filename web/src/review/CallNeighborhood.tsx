import { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { hexRva, sides } from "../cfg/viewport";
import { getCallGraph } from "../sessionApi";
import type { CallGraph, CallNode, SidePair } from "../sessionApi";

function name(node: CallNode) {
  return node.name ?? (node.rva === null ? `#${node.id}` : hexRva(node.rva));
}

function NeighborhoodSide({
  graph,
  label,
}: {
  graph: CallGraph;
  label: string;
}) {
  const { t } = useTranslation();
  const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
  const outgoing = new Map<string, string[]>();
  for (const { source, target } of graph.edges) {
    const node = nodes.get(target);
    if (!node) continue;
    const calls = outgoing.get(source) ?? [];
    calls.push(name(node));
    outgoing.set(source, calls);
  }
  return (
    <>
      {!graph.complete && (
        <p className="review-muted">{t("review.callOmitted")}</p>
      )}
      <div
        className="review-neighborhood-table"
        tabIndex={0}
        role="region"
        aria-label={label}
      >
        <table aria-label={label}>
          <thead>
            <tr>
              <th scope="col">{t("review.hops")}</th>
              <th scope="col">{t("review.function")}</th>
              <th scope="col">{t("review.calls")}</th>
            </tr>
          </thead>
          <tbody>
            {graph.nodes.map((node) => (
              <tr key={node.id}>
                <td>{node.depth}</td>
                <th scope="row">
                  <code>{name(node)}</code>
                </th>
                <td>{outgoing.get(node.id)?.join(", ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function CallNeighborhood({
  matchId,
  token,
}: {
  matchId: number;
  token: string;
}) {
  const { t } = useTranslation();
  const titleId = useId();
  const hopsId = useId();
  const [hops, setHops] = useState(1);
  const [result, setResult] = useState<{
    hops: number;
    value: SidePair<CallGraph> | null;
  }>();
  useEffect(() => {
    const controller = new AbortController();
    void getCallGraph(matchId, hops, token, controller.signal).then(
      (value) => {
        if (!controller.signal.aborted) setResult({ hops, value });
      },
      () => {
        if (!controller.signal.aborted) setResult({ hops, value: null });
      },
    );
    return () => controller.abort();
  }, [matchId, hops, token]);
  const value = result?.hops === hops ? result.value : undefined;
  return (
    <section className="review-panel" aria-labelledby={titleId}>
      <div className="review-panel-heading">
        <h3 id={titleId}>{t("review.callTitle")}</h3>
        <label className="review-inline-field">
          <span id={hopsId}>{t("review.callHops")}</span>
          <select
            aria-labelledby={hopsId}
            value={hops}
            onChange={(event) => setHops(Number(event.target.value))}
          >
            {[1, 2, 3].map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
      </div>
      {value === null ? (
        <p role="alert">{t("review.callError")}</p>
      ) : value ? (
        <div className="review-pair">
          {sides.map((side) => (
            <div key={side} className="review-neighborhood">
              <h4>{t(`cfg.${side}`)}</h4>
              {value[side] ? (
                <NeighborhoodSide
                  graph={value[side]}
                  label={t(`cfg.${side}`)}
                />
              ) : (
                <p className="review-muted">{t("cfg.absent")}</p>
              )}
            </div>
          ))}
        </div>
      ) : (
        <p role="status">{t("review.loading")}</p>
      )}
    </section>
  );
}
