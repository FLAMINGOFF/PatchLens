import type ELK from "./elk-runtime.js";
import type { ElkNode } from "./elk-runtime.js";

export type BlockID = string;
export type BlockStatus = "added" | "removed" | "modified" | "unchanged";

export interface CfgBlock {
  id: BlockID;
  start_rva: number;
  end_rva: number;
  n_insns: number;
  flags: number;
}

export interface CfgEdge {
  src_block: BlockID;
  dst_block: BlockID;
  kind: string;
  case_idx: number;
}

export interface CfgFunction {
  id: number;
  name: string | null;
  entry_rva: number;
}

export interface CfgSide {
  function: CfgFunction;
  blocks: CfgBlock[];
  edges: CfgEdge[];
}

export interface BlockAlignment {
  old: BlockID | null;
  new: BlockID | null;
  status: BlockStatus;
  cost: number | null;
}

export interface CfgResponse {
  match_id: number;
  view_available: boolean;
  old: CfgSide | null;
  new: CfgSide | null;
  alignment: Record<BlockStatus, BlockAlignment[]>;
}

export interface UnionNode {
  id: string;
  status: BlockStatus;
  oldBlocks: CfgBlock[];
  newBlocks: CfgBlock[];
}

export interface UnionEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
  caseIndex: number;
  old: boolean;
  new: boolean;
}

export interface UnionGraph {
  nodes: UnionNode[];
  edges: UnionEdge[];
}

export interface Point {
  x: number;
  y: number;
}

export interface LaidOutNode extends UnionNode, Point {
  width: number;
  height: number;
}

export interface LaidOutEdge extends UnionEdge {
  sections: Point[][];
}

export interface LaidOutGraph {
  width: number;
  height: number;
  nodes: LaidOutNode[];
  edges: LaidOutEdge[];
}

type Side = "old" | "new";

const sides: Side[] = ["old", "new"];
const statuses: BlockStatus[] = ["unchanged", "modified", "removed", "added"];
const minChainLength = 4;
const nodeWidth = 176;
const nodeHeight = 60;

function compareID(a: { id: string }, b: { id: string }) {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function nodeRva(node: UnionNode) {
  return (node.oldBlocks[0] ?? node.newBlocks[0]).start_rva;
}

function compareNode(a: UnionNode, b: UnionNode) {
  return nodeRva(a) - nodeRva(b) || compareID(a, b);
}

function edgeID(
  source: string,
  target: string,
  kind: string,
  caseIndex: number,
) {
  return `edge:${JSON.stringify([source, target, kind, caseIndex])}`;
}

function indexBlocks(side: CfgSide | null) {
  const blocks = side?.blocks ?? [];
  const index = new Map(blocks.map((block) => [block.id, block]));
  if (index.size !== blocks.length) {
    throw new Error("Duplicate block ID in control-flow graph");
  }
  return index;
}

function lookup(index: Map<BlockID, CfgBlock>, id: BlockID | null) {
  if (id === null) return undefined;
  const block = index.get(id);
  if (!block) throw new Error("Block alignment references a missing block");
  return block;
}

function containsEntry(block: CfgBlock | undefined, side: CfgSide | null) {
  if (!block || !side) return false;
  const entry = side.function.entry_rva;
  return block.start_rva <= entry && entry < block.end_rva;
}

/** Pair blocks by the saved alignment and retain every remaining block. */
export function buildUnionGraph(cfg: CfgResponse): UnionGraph {
  const oldBlocks = indexBlocks(cfg.old);
  const newBlocks = indexBlocks(cfg.new);
  const membership: Record<Side, Map<BlockID, string>> = {
    old: new Map(),
    new: new Map(),
  };
  const nodes: UnionNode[] = [];
  const entries = new Set<string>();

  function addNode(
    status: BlockStatus,
    old: CfgBlock | undefined,
    newer: CfgBlock | undefined,
  ) {
    if (
      (old && membership.old.has(old.id)) ||
      (newer && membership.new.has(newer.id))
    ) {
      throw new Error("Control-flow graph block has multiple alignments");
    }
    const id = `block:${old?.id ?? ""}:${newer?.id ?? ""}`;
    if (old) membership.old.set(old.id, id);
    if (newer) membership.new.set(newer.id, id);
    nodes.push({
      id,
      status,
      oldBlocks: old ? [old] : [],
      newBlocks: newer ? [newer] : [],
    });
    if (containsEntry(old, cfg.old) || containsEntry(newer, cfg.new)) {
      entries.add(id);
    }
  }

  for (const status of statuses) {
    for (const edit of cfg.alignment[status]) {
      const old = lookup(oldBlocks, edit.old);
      const newer = lookup(newBlocks, edit.new);
      if (
        edit.status !== status ||
        (status !== "added") !== Boolean(old) ||
        (status !== "removed") !== Boolean(newer)
      ) {
        throw new Error("Invalid control-flow graph alignment");
      }
      addNode(status, old, newer);
    }
  }
  for (const [id, block] of oldBlocks) {
    if (!membership.old.has(id)) addNode("removed", block, undefined);
  }
  for (const [id, block] of newBlocks) {
    if (!membership.new.has(id)) addNode("added", undefined, block);
  }

  const edges = new Map<string, UnionEdge>();
  for (const side of sides) {
    for (const { src_block, dst_block, kind, case_idx: caseIndex } of cfg[side]
      ?.edges ?? []) {
      const source = membership[side].get(src_block);
      const target = membership[side].get(dst_block);
      if (!source || !target)
        throw new Error("Missing block at control-flow graph edge");
      const id = edgeID(source, target, kind, caseIndex);
      const edge = edges.get(id) ?? {
        id,
        source,
        target,
        kind,
        caseIndex,
        old: false,
        new: false,
      };
      edge[side] = true;
      edges.set(id, edge);
    }
  }
  return foldChains(
    {
      nodes: nodes.sort(compareNode),
      edges: [...edges.values()].sort(compareID),
    },
    entries,
  );
}

function appendEdge(
  index: Map<string, UnionEdge[]>,
  id: string,
  edge: UnionEdge,
) {
  const adjacent = index.get(id);
  if (adjacent) adjacent.push(edge);
  else index.set(id, [edge]);
}

function isStraight(edge: UnionEdge) {
  return (
    edge.old &&
    edge.new &&
    (edge.kind === "fallthrough" || edge.kind === "jump")
  );
}

function foldChains(
  graph: UnionGraph,
  entries: ReadonlySet<string>,
): UnionGraph {
  const incoming = new Map<string, UnionEdge[]>();
  const outgoing = new Map<string, UnionEdge[]>();
  const keep = new Set(entries);
  const byID = new Map(graph.nodes.map((node) => [node.id, node]));
  for (const edge of graph.edges) {
    appendEdge(incoming, edge.target, edge);
    appendEdge(outgoing, edge.source, edge);
    if (byID.get(edge.source)?.status !== "unchanged") keep.add(edge.target);
    if (byID.get(edge.target)?.status !== "unchanged") keep.add(edge.source);
  }

  const chains = new Map<string, { previous: string; next: string }>();
  for (const node of graph.nodes) {
    const inc = incoming.get(node.id);
    const out = outgoing.get(node.id);
    if (
      node.status !== "unchanged" ||
      keep.has(node.id) ||
      inc?.length !== 1 ||
      out?.length !== 1
    )
      continue;
    if (isStraight(inc[0]) && isStraight(out[0])) {
      chains.set(node.id, { previous: inc[0].source, next: out[0].target });
    }
  }

  const replaced = new Map<string, string>();
  const folded: UnionNode[] = [];
  for (const [start, { previous }] of chains) {
    // A pure cycle has no head, so no part of it is folded.
    if (chains.has(previous)) continue;
    const sequence = [start];
    let next = chains.get(start)?.next;
    while (next !== undefined && chains.has(next)) {
      sequence.push(next);
      next = chains.get(next)?.next;
    }
    if (sequence.length < minChainLength || next === previous) continue;

    const id = `chain:${start}`;
    const node: UnionNode = {
      id,
      status: "unchanged",
      oldBlocks: [],
      newBlocks: [],
    };
    for (const original of sequence) {
      const member = byID.get(original);
      if (!member) throw new Error("Missing block in control-flow graph chain");
      node.oldBlocks.push(...member.oldBlocks);
      node.newBlocks.push(...member.newBlocks);
      replaced.set(original, id);
    }
    folded.push(node);
  }
  if (!folded.length) return graph;

  const edges: UnionEdge[] = [];
  for (const edge of graph.edges) {
    const source = replaced.get(edge.source) ?? edge.source;
    const target = replaced.get(edge.target) ?? edge.target;
    if (source === target && edge.source !== edge.target) continue;
    edges.push({
      ...edge,
      source,
      target,
      id: edgeID(source, target, edge.kind, edge.caseIndex),
    });
  }
  const nodes = graph.nodes.filter((node) => !replaced.has(node.id));
  return {
    nodes: [...nodes, ...folded].sort(compareNode),
    edges: edges.sort(compareID),
  };
}

let engine: Promise<ELK> | undefined;

async function createEngine() {
  const { default: Elk } = await import("./elk-runtime.js");
  return new Elk({ algorithms: ["layered"] });
}

/** Lay out both sides by placing the union once in a common coordinate space. */
export async function layoutUnionGraph(
  graph: UnionGraph,
): Promise<LaidOutGraph> {
  if (!graph.nodes.length) return { width: 0, height: 0, nodes: [], edges: [] };

  const model: ElkNode = {
    id: "cfg",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "DOWN",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.randomSeed": "1",
      "elk.spacing.nodeNode": "32",
      "elk.layered.spacing.nodeNodeBetweenLayers": "48",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
      "elk.layered.cycleBreaking.strategy": "GREEDY_MODEL_ORDER",
    },
    children: graph.nodes.map(({ id }) => ({
      id,
      width: nodeWidth,
      height: nodeHeight,
    })),
    edges: graph.edges.map(({ id, source, target }) => ({
      id,
      sources: [source],
      targets: [target],
    })),
  };
  const result = await (await (engine ??= createEngine())).layout(model);
  const nodes = new Map(result.children?.map((node) => [node.id, node]));
  const edges = new Map(result.edges?.map((edge) => [edge.id, edge]));
  const { width, height } = result;
  if (width === undefined || height === undefined)
    throw new Error("Control-flow graph is missing layout bounds");

  return {
    width,
    height,
    nodes: graph.nodes.map((node) => {
      const placement = nodes.get(node.id);
      if (
        !placement ||
        placement.x === undefined ||
        placement.y === undefined ||
        placement.width === undefined ||
        placement.height === undefined
      ) {
        throw new Error(
          "Control-flow graph block is missing layout coordinates",
        );
      }
      return {
        ...node,
        x: placement.x,
        y: placement.y,
        width: placement.width,
        height: placement.height,
      };
    }),
    edges: graph.edges.map((edge) => {
      const sections = edges.get(edge.id)?.sections;
      if (!sections?.length)
        throw new Error("Control-flow graph edge is missing a layout route");
      return {
        ...edge,
        sections: sections.map(({ startPoint, bendPoints, endPoint }) => [
          startPoint,
          ...(bendPoints ?? []),
          endPoint,
        ]),
      };
    }),
  };
}
