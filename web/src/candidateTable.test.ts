import { describe, expect, test } from "vitest";
import { nextSort, selectCandidates } from "./candidateTable";
import type { Candidate } from "./sessionApi";

const absent = { name: null, rva: null };
const one = { added: 1, removed: 0, modified: 0 };
const items: Candidate[] = [
  {
    rank: 1,
    match_id: 16,
    old: absent,
    new: { name: "BufferWrite", rva: 48 },
    module: "fixture-one",
    score: 0.8,
    rules: [{ rule_id: "generic.added-length-check" }],
    blocks: one,
    breakdown: { rules: 0.8 },
  },
  {
    rank: 2,
    match_id: 12,
    old: { name: "ComputeValue", rva: 32 },
    new: { name: "ComputeValue", rva: 96 },
    module: "fixture-two",
    score: 0.5,
    rules: [],
    blocks: null,
    breakdown: { magnitude: 0.5 },
  },
  {
    rank: 3,
    match_id: 2,
    old: absent,
    new: { name: "buffer_copy", rva: 64 },
    module: "fixture-one",
    score: 0.5,
    rules: [{ rule_id: "generic.null-check" }],
    blocks: { ...one, modified: 2 },
    breakdown: { reach: 0.5 },
  },
];
const noFilters = { search: "", rule: "", module: "" };
const rank = { key: "rank", order: "ascending" } as const;

describe("candidate table", () => {
  test("combines case-insensitive multi-field search with exact module and rule filters", () => {
    const result = selectCandidates(
      items,
      {
        search: "  BUFFER    0x40  ",
        rule: "generic.null-check",
        module: "fixture-one",
      },
      rank,
      "en",
    );
    expect(result.map((item) => item.match_id)).toEqual([2]);
    expect(
      selectCandidates(
        items,
        { ...noFilters, module: "fixture-two", rule: "generic.null-check" },
        rank,
        "en",
      ),
    ).toEqual([]);
  });

  test("sorts numeric terms in both directions with deterministic ties", () => {
    const byScore = nextSort(rank, "score");
    expect(byScore).toEqual({ key: "score", order: "descending" });
    expect(
      selectCandidates(items, noFilters, byScore, "en").map(
        (item) => item.rank,
      ),
    ).toEqual([1, 2, 3]);
    expect(
      selectCandidates(items, noFilters, nextSort(byScore, "score"), "en").map(
        (item) => item.rank,
      ),
    ).toEqual([2, 3, 1]);
    expect(items.map((item) => item.rank)).toEqual([1, 2, 3]);
  });

  test("sorts summed changed blocks and places unavailable counts last", () => {
    const byBlocks = nextSort(rank, "blocks");
    expect(
      selectCandidates(items, noFilters, byBlocks, "en").map(
        (item) => item.rank,
      ),
    ).toEqual([3, 1, 2]);
    expect(
      selectCandidates(
        items,
        noFilters,
        nextSort(byBlocks, "blocks"),
        "en",
      ).map((item) => item.rank),
    ).toEqual([1, 3, 2]);
  });
});
