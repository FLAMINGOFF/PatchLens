import type { Candidate, Endpoint } from "./sessionApi";

export type SortKey = "rank" | "old" | "new" | "score" | "blocks";
export type SortOrder = "ascending" | "descending";

export interface Sort {
  key: SortKey;
  order: SortOrder;
}

export interface Filters {
  search: string;
  rule: string;
  module: string;
}

export function nextSort(current: Sort, key: SortKey): Sort {
  const order =
    current.key === key
      ? current.order === "ascending"
        ? "descending"
        : "ascending"
      : key === "score" || key === "blocks"
        ? "descending"
        : "ascending";
  return { key, order };
}

export function formatRva(value: number | null) {
  return value === null ? null : `0x${value.toString(16)}`;
}

export function candidateName(candidate: Candidate): string {
  return (
    candidate.new.name ??
    candidate.old.name ??
    formatRva(candidate.new.rva ?? candidate.old.rva) ??
    `#${candidate.match_id}`
  );
}

export function blockCount(blocks: Candidate["blocks"]) {
  return blocks === null
    ? null
    : blocks.added + blocks.removed + blocks.modified;
}

function endpointLabel(endpoint: Endpoint) {
  return endpoint.name ?? formatRva(endpoint.rva);
}

function sortValue(candidate: Candidate, key: SortKey) {
  switch (key) {
    case "old":
    case "new":
      return endpointLabel(candidate[key]);
    case "blocks":
      return blockCount(candidate.blocks);
    case "rank":
    case "score":
      return candidate[key];
  }
}

export function selectCandidates(
  items: readonly Candidate[],
  { search, rule, module }: Filters,
  sort: Sort,
  locale: string,
): Candidate[] {
  const terms = search
    .trim()
    .toLocaleLowerCase(locale)
    .split(/\s+/)
    .filter(Boolean);
  const collator = new Intl.Collator(locale, {
    numeric: true,
    sensitivity: "base",
  });
  return items
    .filter((item) => {
      if (module && item.module !== module) {
        return false;
      }
      if (rule && !item.rules.some((hit) => hit.rule_id === rule)) {
        return false;
      }
      if (!terms.length) {
        return true;
      }
      const fields = [
        item.old.name,
        formatRva(item.old.rva),
        item.new.name,
        formatRva(item.new.rva),
        item.module,
        ...item.rules.map((hit) => hit.rule_id),
      ]
        .filter((value): value is string => typeof value === "string")
        .map((value) => value.toLocaleLowerCase(locale));
      return terms.every((term) =>
        fields.some((field) => field.includes(term)),
      );
    })
    .sort((left, right) => {
      const a = sortValue(left, sort.key);
      const b = sortValue(right, sort.key);
      if (a === null || b === null) {
        return (
          Number(a === null) - Number(b === null) || left.rank - right.rank
        );
      }
      const order =
        typeof a === "number" && typeof b === "number"
          ? a - b
          : collator.compare(String(a), String(b));
      return (
        (sort.order === "ascending" ? order : -order) || left.rank - right.rank
      );
    });
}
