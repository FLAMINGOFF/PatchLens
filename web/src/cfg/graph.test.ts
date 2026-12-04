import { describe, expect, it } from "vitest";
import { buildUnionGraph, layoutUnionGraph } from "./graph";
import type {
  BlockAlignment,
  CfgBlock,
  CfgEdge,
  CfgResponse,
  CfgSide,
} from "./graph";

function block(id: string, rva: number): CfgBlock {
  return { id, start_rva: rva, end_rva: rva + 4, n_insns: 1, flags: 0 };
}

function edge(
  source: string,
  target: string,
  kind = "fallthrough",
  caseIndex = -1,
): CfgEdge {
  return { src_block: source, dst_block: target, kind, case_idx: caseIndex };
}

function side(
  blocks: CfgBlock[],
  edges: CfgEdge[],
  entry = blocks[0]?.start_rva ?? 0,
): CfgSide {
  return {
    function: { id: 1, name: "fixture", entry_rva: entry },
    blocks,
    edges,
  };
}

function cfg(
  old: CfgSide | null,
  newer: CfgSide | null,
  edits: BlockAlignment[],
): CfgResponse {
  const alignment: CfgResponse["alignment"] = {
    added: [],
    removed: [],
    modified: [],
    unchanged: [],
  };
  for (const edit of edits) alignment[edit.status].push(edit);
  return {
    match_id: 1,
    view_available: old !== null || newer !== null,
    old,
    new: newer,
    alignment,
  };
}

function mixedGraph() {
  const first = "-9007199254741009";
  return cfg(
    side(
      [block(first, 0), block("2", 4), block("3", 8)],
      [
        edge(first, "2"),
        edge(first, "2", "switch", 1),
        edge(first, "3", "false"),
      ],
    ),
    side(
      [block("10", 0), block("20", 4), block("3", 8), block("31", 12)],
      [
        edge("10", "20"),
        edge("10", "20", "switch", 2),
        edge("10", "3", "true"),
        edge("10", "31", "true"),
      ],
    ),
    [
      { old: first, new: "10", status: "modified", cost: 0.2 },
      { old: "2", new: "20", status: "unchanged", cost: 0 },
      { old: null, new: "31", status: "added", cost: null },
    ],
  );
}

function line(length: number, changed = -1, cycle = false) {
  const old = Array.from({ length }, (_, i) => block(`${i + 1}`, i * 4));
  const newer = Array.from({ length }, (_, i) => block(`${i + 101}`, i * 4));
  function path(blocks: CfgBlock[]) {
    const edges = blocks.slice(1).map((dest, i) => edge(blocks[i].id, dest.id));
    if (cycle) edges.push(edge(blocks[length - 1].id, blocks[0].id, "jump"));
    return side(blocks, edges);
  }
  const edits: BlockAlignment[] = old.map((left, i) => ({
    old: left.id,
    new: newer[i].id,
    status: i === changed ? "modified" : "unchanged",
    cost: i === changed ? 0.2 : 0,
  }));
  return cfg(path(old), path(newer), edits);
}

function reversed(input: CfgResponse): CfgResponse {
  function reverseSide(side: CfgSide | null) {
    return side
      ? {
          ...side,
          blocks: [...side.blocks].reverse(),
          edges: [...side.edges].reverse(),
        }
      : null;
  }
  return {
    ...input,
    old: reverseSide(input.old),
    new: reverseSide(input.new),
    alignment: {
      added: [...input.alignment.added].reverse(),
      removed: [...input.alignment.removed].reverse(),
      modified: [...input.alignment.modified].reverse(),
      unchanged: [...input.alignment.unchanged].reverse(),
    },
  };
}

describe("paired control-flow graph", () => {
  it("pairs only by alignment and retains side-specific blocks and labeled edges", () => {
    const input = mixedGraph();
    const graph = buildUnionGraph(input);
    expect(
      graph.nodes.map(({ status, oldBlocks, newBlocks }) => [
        status,
        oldBlocks.map((block) => block.id),
        newBlocks.map((block) => block.id),
      ]),
    ).toEqual([
      ["modified", ["-9007199254741009"], ["10"]],
      ["unchanged", ["2"], ["20"]],
      ["removed", ["3"], []],
      ["added", [], ["3"]],
      ["added", [], ["31"]],
    ]);
    expect(
      graph.edges.map(({ kind, caseIndex, old, new: newer }) => [
        kind,
        caseIndex,
        old,
        newer,
      ]),
    ).toEqual(
      expect.arrayContaining([
        ["fallthrough", -1, true, true],
        ["switch", 1, true, false],
        ["switch", 2, false, true],
        ["false", -1, true, false],
        ["true", -1, false, true],
      ]),
    );
    expect(graph.edges).toHaveLength(6);
    expect(buildUnionGraph(reversed(input))).toEqual(graph);
  });

  it("rejects contradictory alignment and edges with unknown blocks", () => {
    const input = mixedGraph();
    input.alignment.modified.push(input.alignment.modified[0]);
    expect(() => buildUnionGraph(input)).toThrow("multiple alignments");
    const incomplete = cfg(side([block("1", 0)], [edge("1", "2")]), null, []);
    expect(() => buildUnionGraph(incomplete)).toThrow("Missing block");
  });

  it("folds only long unchanged internal chains and preserves member order", () => {
    const graph = buildUnionGraph(line(8));
    const [entry, folded, exit] = graph.nodes;
    expect(graph.nodes).toHaveLength(3);
    expect(entry.oldBlocks.map((block) => block.id)).toEqual(["1"]);
    expect(exit.oldBlocks.map((block) => block.id)).toEqual(["8"]);
    expect(folded.oldBlocks.map((block) => block.id)).toEqual([
      "2",
      "3",
      "4",
      "5",
      "6",
      "7",
    ]);
    expect(folded.newBlocks.map((block) => block.id)).toEqual([
      "102",
      "103",
      "104",
      "105",
      "106",
      "107",
    ]);
    expect(
      graph.edges.map(({ source, target, old, new: newer }) => [
        source,
        target,
        old,
        newer,
      ]),
    ).toEqual([
      [entry.id, folded.id, true, true],
      [folded.id, exit.id, true, true],
    ]);
    expect(buildUnionGraph(reversed(line(8)))).toEqual(graph);
    expect(buildUnionGraph(line(5)).nodes).toHaveLength(5);
  });

  it("preserves cycles and context around a changed block or edge", () => {
    expect(buildUnionGraph(line(8, -1, true)).nodes).toHaveLength(8);
    expect(buildUnionGraph(line(11, 5)).nodes).toHaveLength(11);

    const changedEdge = line(8);
    if (changedEdge.new) changedEdge.new.edges[3].kind = "jump";
    expect(buildUnionGraph(changedEdge).nodes).toHaveLength(8);

    const branched = line(10);
    branched.old?.edges.push(edge("6", "10", "true"));
    branched.new?.edges.push(edge("106", "110", "true"));
    const graph = buildUnionGraph(branched);
    const branch = graph.nodes.find((node) => node.oldBlocks[0]?.id === "6");
    expect(branch?.oldBlocks).toHaveLength(1);
    expect(
      graph.edges.filter((item) => item.source === branch?.id),
    ).toHaveLength(2);
  });

  it("lays out a shared graph once with stable coordinates and directed edge routes", async () => {
    const input = mixedGraph();
    const layout = await layoutUnionGraph(buildUnionGraph(input));
    const repeat = await layoutUnionGraph(buildUnionGraph(reversed(input)));
    expect(repeat).toEqual(layout);
    expect(layout.width).toBeGreaterThan(0);
    expect(layout.height).toBeGreaterThan(0);

    const pairedOld = layout.nodes.find(
      (node) => node.oldBlocks[0]?.id === "-9007199254741009",
    );
    const pairedNew = layout.nodes.find(
      (node) => node.newBlocks[0]?.id === "10",
    );
    expect(pairedOld).toBe(pairedNew);
    const sharedEdge = layout.edges.find((item) => item.old && item.new);
    if (!pairedOld || !sharedEdge)
      throw new Error("Synthetic graph is missing a paired node or edge");
    const target = layout.nodes.find((node) => node.id === sharedEdge.target);
    if (!target) throw new Error("Synthetic graph edge has no layout target");
    expect(target.y).toBeGreaterThan(pairedOld.y + pairedOld.height);
    expect(sharedEdge.sections[0][0].y).toBe(pairedOld.y + pairedOld.height);
    expect(sharedEdge.sections.at(-1)?.at(-1)?.y).toBe(target.y);
    expect(
      layout.edges.every((item) =>
        item.sections.every((section) => section.length >= 2),
      ),
    ).toBe(true);
  });

  it("handles absent and one-sided views", async () => {
    await expect(
      layoutUnionGraph(buildUnionGraph(cfg(null, null, []))),
    ).resolves.toEqual({
      width: 0,
      height: 0,
      nodes: [],
      edges: [],
    });
    const onlyOld = cfg(
      side([block("1", 0), block("2", 4)], [edge("1", "2")]),
      null,
      [],
    );
    const layout = await layoutUnionGraph(buildUnionGraph(onlyOld));
    expect(layout.nodes.map((node) => node.status)).toEqual([
      "removed",
      "removed",
    ]);
    expect(layout.nodes.every((node) => node.newBlocks.length === 0)).toBe(
      true,
    );
    expect(layout.edges[0]).toMatchObject({ old: true, new: false });
  });
});
