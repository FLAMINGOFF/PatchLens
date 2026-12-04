import type { LaidOutGraph, LaidOutNode, Point } from "./graph";

export type Side = "old" | "new";
export const sides: readonly Side[] = ["old", "new"];

export interface Viewport extends Point {
  scale: number;
}

export interface Size {
  width: number;
  height: number;
  paneWidth: number;
  newOffset: number;
}

export function fitViewport(graph: LaidOutGraph, size: Size): Viewport {
  const scale = Math.max(
    0.00001,
    Math.min(
      1,
      (size.paneWidth - 32) / Math.max(graph.width, 1),
      (size.height - 32) / Math.max(graph.height, 1),
    ),
  );
  return {
    x: (size.paneWidth - graph.width * scale) / 2,
    y: (size.height - graph.height * scale) / 2,
    scale,
  };
}

export function zoomViewport(
  view: Viewport,
  anchor: Point,
  factor: number,
  minScale: number,
): Viewport {
  const scale = Math.max(minScale, Math.min(5, view.scale * factor));
  const ratio = scale / view.scale;
  return {
    x: anchor.x - (anchor.x - view.x) * ratio,
    y: anchor.y - (anchor.y - view.y) * ratio,
    scale,
  };
}

export function nodeAt(
  graph: LaidOutGraph,
  viewport: Viewport,
  side: Side,
  point: Point,
): LaidOutNode | undefined {
  const x = (point.x - viewport.x) / viewport.scale;
  const y = (point.y - viewport.y) / viewport.scale;
  return graph.nodes.find(
    (node) =>
      sideBlocks(node, side).length > 0 &&
      x >= node.x &&
      x <= node.x + node.width &&
      y >= node.y &&
      y <= node.y + node.height,
  );
}

export function sideBlocks(node: LaidOutNode, side: Side) {
  return side === "old" ? node.oldBlocks : node.newBlocks;
}

export function arrowHead(points: Point[]): [Point, Point, Point] | undefined {
  const tip = points.at(-1);
  if (!tip) return undefined;
  for (let index = points.length - 2; index >= 0; index--) {
    const from = points[index];
    const length = Math.hypot(tip.x - from.x, tip.y - from.y);
    if (length > 0) {
      const dx = (tip.x - from.x) / length;
      const dy = (tip.y - from.y) / length;
      return [
        { x: tip.x - 7 * dx + 3.5 * dy, y: tip.y - 7 * dy - 3.5 * dx },
        tip,
        { x: tip.x - 7 * dx - 3.5 * dy, y: tip.y - 7 * dy + 3.5 * dx },
      ];
    }
  }
  return undefined;
}

export function hexRva(value: number) {
  return `0x${value.toString(16)}`;
}
