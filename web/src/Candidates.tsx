import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  blockCount,
  candidateName,
  formatRva,
  nextSort,
  selectCandidates,
} from "./candidateTable";
import type { Filters, Sort, SortKey } from "./candidateTable";
import type { Candidate, CandidateCollection, Endpoint } from "./sessionApi";
import { noisePercent } from "./noiseRatio";

const defaultFilters = { search: "", rule: "", module: "" };
const rowsPerPage = 50;
const scoreTerms = ["rules", "magnitude", "reach", "advisory", "noise"];

function FunctionName({ endpoint }: { endpoint: Endpoint }) {
  const { t } = useTranslation();
  const rva = formatRva(endpoint.rva);
  if (endpoint.name === null && rva === null) {
    return (
      <span className="muted" aria-label={t("table.absent")}>
        —
      </span>
    );
  }
  return (
    <div className="function-name">
      <code>{endpoint.name ?? t("table.unnamed")}</code>
      {rva !== null && <code className="rva">{rva}</code>}
    </div>
  );
}

function BlockCounts({ blocks }: { blocks: Candidate["blocks"] }) {
  const { t } = useTranslation();
  if (blocks === null) {
    return (
      <span className="muted" aria-label={t("table.unavailable")}>
        —
      </span>
    );
  }
  return (
    <div className="block-counts">
      <strong>{blockCount(blocks)}</strong>
      <span
        aria-label={t("table.addedCount", { count: blocks.added })}
        className="block-added"
      >
        +{blocks.added}
      </span>
      <span
        aria-label={t("table.removedCount", { count: blocks.removed })}
        className="block-removed"
      >
        −{blocks.removed}
      </span>
      <span
        aria-label={t("table.modifiedCount", { count: blocks.modified })}
        className="block-modified"
      >
        ~{blocks.modified}
      </span>
    </div>
  );
}

function Score({
  candidate,
  formatter,
}: {
  candidate: Candidate;
  formatter: Intl.NumberFormat;
}) {
  const { t } = useTranslation();
  return (
    <details className="score-details">
      <summary>
        {formatter.format(candidate.score)}
        <span className="sr-only"> {t("table.breakdown")}</span>
      </summary>
      <dl>
        {scoreTerms.map((term) => (
          <div key={term}>
            <dt>{t(`terms.${term}`)}</dt>
            <dd>
              {candidate.breakdown[term] === undefined
                ? "—"
                : formatter.format(candidate.breakdown[term])}
            </dd>
          </div>
        ))}
      </dl>
    </details>
  );
}

export function Candidates({
  candidates,
  onOpenCfg,
  loading,
}: {
  candidates: CandidateCollection;
  onOpenCfg?: (candidate: Candidate) => void;
  loading?: boolean;
}) {
  const { i18n, t } = useTranslation();
  const [filters, setFilters] = useState<Filters>(defaultFilters);
  const [sort, setSort] = useState<Sort>({ key: "rank", order: "ascending" });
  const [page, setPage] = useState(0);
  const formatter = useMemo(
    () => new Intl.NumberFormat(i18n.language, { maximumFractionDigits: 6 }),
    [i18n.language],
  );
  const visible = useMemo(
    () => selectCandidates(candidates.items, filters, sort, i18n.language),
    [candidates.items, filters, sort, i18n.language],
  );
  const pageCount = Math.ceil(visible.length / rowsPerPage);
  const rows = visible.slice(page * rowsPerPage, (page + 1) * rowsPerPage);
  const hasNoise = candidates.items.some(
    (candidate) => candidate.noise_ratio != null,
  );
  const options = useMemo(() => {
    const collator = new Intl.Collator(i18n.language);
    const rules = new Set<string>();
    const modules = new Set<string>();
    for (const candidate of candidates.items) {
      if (candidate.module) {
        modules.add(candidate.module);
      }
      for (const hit of candidate.rules) {
        rules.add(hit.rule_id);
      }
    }
    return {
      rules: [...rules].sort(collator.compare),
      modules: [...modules].sort(collator.compare),
    };
  }, [candidates.items, i18n.language]);

  if (!candidates.ranked || !candidates.items.length) {
    return (
      <p className="table-state">
        {candidates.ranked ? t("candidates.empty") : t("candidates.unranked")}
      </p>
    );
  }

  function filter(key: keyof Filters, value: string) {
    setFilters((current) => ({ ...current, [key]: value }));
    setPage(0);
  }

  function sortHeading(column: SortKey) {
    const order = sort.key === column ? sort.order : undefined;
    return (
      <th key={column} scope="col" aria-sort={order}>
        <button
          type="button"
          className="sort-button"
          onClick={() => {
            setSort((current) => nextSort(current, column));
            setPage(0);
          }}
        >
          {t(`table.${column}`)}
          <span aria-hidden="true">
            {order === "ascending" ? "↑" : order === "descending" ? "↓" : "↕"}
          </span>
        </button>
      </th>
    );
  }

  return (
    <>
      <div className="filters">
        <label className="search-filter">
          <span>{t("candidates.search")}</span>
          <input
            type="search"
            value={filters.search}
            onChange={(event) => filter("search", event.target.value)}
          />
        </label>
        <label>
          <span id="rule-filter-label">{t("candidates.ruleFilter")}</span>
          <select
            aria-labelledby="rule-filter-label"
            value={filters.rule}
            onChange={(event) => filter("rule", event.target.value)}
          >
            <option value="">{t("candidates.allRules")}</option>
            {options.rules.map((rule) => (
              <option key={rule}>{rule}</option>
            ))}
          </select>
        </label>
        <label>
          <span id="module-filter-label">{t("candidates.moduleFilter")}</span>
          <select
            aria-labelledby="module-filter-label"
            value={filters.module}
            onChange={(event) => filter("module", event.target.value)}
          >
            <option value="">{t("candidates.allModules")}</option>
            {options.modules.map((module) => (
              <option key={module}>{module}</option>
            ))}
          </select>
        </label>
        <p className="shown-count" role="status">
          {t("candidates.shown", {
            shown: formatter.format(visible.length),
            total: formatter.format(candidates.items.length),
          })}
        </p>
      </div>
      {visible.length ? (
        <div
          className="table-scroll"
          tabIndex={0}
          role="region"
          aria-label={t("candidates.title")}
        >
          <table aria-labelledby="candidates-heading">
            <thead>
              <tr>
                {sortHeading("rank")}
                {sortHeading("old")}
                {sortHeading("new")}
                <th scope="col">{t("table.module")}</th>
                {sortHeading("score")}
                <th scope="col">{t("table.rules")}</th>
                {sortHeading("blocks")}
                {hasNoise && (
                  <th scope="col" title={t("noise.functionExplanation")}>
                    {t("noise.label")}
                  </th>
                )}
                {onOpenCfg && <th scope="col">{t("cfg.graphColumn")}</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((candidate) => (
                <tr key={candidate.match_id}>
                  <th scope="row" className="candidate-rank">
                    {candidate.rank}
                  </th>
                  <td>
                    <FunctionName endpoint={candidate.old} />
                  </td>
                  <td>
                    <FunctionName endpoint={candidate.new} />
                  </td>
                  <td className="module-name">
                    {candidate.module ? (
                      <code>{candidate.module}</code>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td>
                    <Score candidate={candidate} formatter={formatter} />
                  </td>
                  <td>
                    {candidate.rules.length ? (
                      <ul className="rule-list">
                        {candidate.rules.map((rule) => (
                          <li key={rule.rule_id}>{rule.rule_id}</li>
                        ))}
                      </ul>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td>
                    <BlockCounts blocks={candidate.blocks} />
                  </td>
                  {hasNoise && (
                    <td className="noise-ratio" data-candidate-noise>
                      {noisePercent(candidate.noise_ratio, i18n.language) ??
                        t("noise.unmeasured")}
                    </td>
                  )}
                  {onOpenCfg && (
                    <td>
                      <button
                        type="button"
                        className="button secondary cfg-open-action"
                        disabled={loading}
                        aria-label={t("cfg.openFor", {
                          name: candidateName(candidate),
                        })}
                        onClick={() => onOpenCfg(candidate)}
                      >
                        {t("cfg.open")}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="table-state empty-filter">
          <p>{t("candidates.noMatches")}</p>
          <button
            className="button secondary"
            type="button"
            onClick={() => {
              setFilters(defaultFilters);
              setPage(0);
            }}
          >
            {t("candidates.clearFilters")}
          </button>
        </div>
      )}
      {pageCount > 1 && (
        <div className="pagination">
          <button
            className="button secondary"
            type="button"
            disabled={page === 0}
            onClick={() => setPage(page - 1)}
          >
            {t("candidates.previous")}
          </button>
          <span role="status">
            {t("candidates.page", { page: page + 1, pages: pageCount })}
          </span>
          <button
            className="button secondary"
            type="button"
            disabled={page + 1 === pageCount}
            onClick={() => setPage(page + 1)}
          >
            {t("candidates.next")}
          </button>
        </div>
      )}
    </>
  );
}
