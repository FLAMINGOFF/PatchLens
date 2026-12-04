import type { LaidOutGraph, LaidOutNode, Point } from "./graph";
import { arrowHead, hexRva, sideBlocks, sides } from "./viewport";
import type { Side, Size, Viewport } from "./viewport";

export interface GraphRenderer {
  draw: (size: Size, view: Viewport, selected: string | null) => void;
  destroy: () => void;
}

export interface Palette {
  node: Record<
    LaidOutNode["status"],
    { fill: string; stroke: string; mark: string }
  >;
  edge: string;
  placeholder: string;
  selected: string;
  label: string;
  paper: string;
}

export function palette(dark: boolean): Palette {
  return {
    node: {
      unchanged: {
        fill: dark ? "#263245" : "#e9eef5",
        stroke: dark ? "#7587a3" : "#8293ad",
        mark: "=",
      },
      modified: {
        fill: dark ? "#40341d" : "#fff0c9",
        stroke: dark ? "#fac977" : "#9b6412",
        mark: "~",
      },
      added: {
        fill: dark ? "#213b31" : "#def3e8",
        stroke: dark ? "#85d6ae" : "#318363",
        mark: "+",
      },
      removed: {
        fill: dark ? "#412a32" : "#fce6e9",
        stroke: dark ? "#ffa1ad" : "#aa4c64",
        mark: "−",
      },
    },
    edge: dark ? "#91a4c1" : "#566b88",
    placeholder: dark ? "#61718c" : "#8393ac",
    selected: dark ? "#abc2ff" : "#234ec2",
    label: dark ? "#eaf0f9" : "#182335",
    paper: dark ? "#19212e" : "#ffffff",
  };
}

export function darkGraphTheme() {
  const preference = document.documentElement.dataset.theme;
  return (
    preference === "dark" ||
    (preference !== "light" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches)
  );
}

export function graphLines(graph: LaidOutGraph, side: Side, colors: Palette) {
  return graph.edges
    .filter((edge) => edge[side])
    .map((edge) => ({
      color:
        edge.old && edge.new
          ? colors.edge
          : colors.node[side === "old" ? "removed" : "added"].stroke,
      sections: edge.sections,
    }));
}

export function createCanvasRenderer(
  host: HTMLElement,
  graph: LaidOutGraph,
  colors: Palette,
): GraphRenderer | undefined {
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("2d");
  if (!context) return undefined;
  host.append(canvas);
  host.dataset.cfgRenderer = "canvas";
  const lines = {
    old: graphLines(graph, "old", colors),
    new: graphLines(graph, "new", colors),
  };
  const resolution = Math.min(window.devicePixelRatio || 1, 2);

  function trail(points: Point[], ctx: CanvasRenderingContext2D) {
    const first = points[0];
    if (!first) return;
    ctx.moveTo(first.x, first.y);
    for (const point of points.slice(1)) ctx.lineTo(point.x, point.y);
  }

  return {
    draw(size, view, selected) {
      const pixelWidth = Math.round(size.width * resolution);
      const pixelHeight = Math.round(size.height * resolution);
      if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
        canvas.width = pixelWidth;
        canvas.height = pixelHeight;
      }
      context.setTransform(resolution, 0, 0, resolution, 0, 0);
      context.clearRect(0, 0, size.width, size.height);
      for (const side of sides) {
        const offset = side === "old" ? 0 : size.newOffset;
        context.save();
        context.beginPath();
        context.rect(offset, 0, size.paneWidth, size.height);
        context.clip();
        context.translate(offset + view.x, view.y);
        context.scale(view.scale, view.scale);
        context.lineWidth = 1.5;
        for (const line of lines[side]) {
          context.beginPath();
          context.strokeStyle = line.color;
          for (const section of line.sections) {
            trail(section, context);
            trail(arrowHead(section) ?? [], context);
          }
          context.stroke();
        }
        for (const node of graph.nodes) {
          const first = sideBlocks(node, side)[0];
          const style = colors.node[node.status];
          if (first) {
            context.fillStyle = style.fill;
            context.fillRect(node.x, node.y, node.width, node.height);
          }
          context.lineWidth = node.id === selected ? 3 : 1.5;
          context.strokeStyle =
            node.id === selected
              ? colors.selected
              : first
                ? style.stroke
                : colors.placeholder;
          context.setLineDash(first ? [] : [4, 4]);
          context.strokeRect(node.x, node.y, node.width, node.height);
          if (first && view.scale >= 0.35) {
            context.font = "14px monospace";
            context.fillStyle = colors.label;
            context.fillText(
              `${style.mark}  ${hexRva(first.start_rva)}`,
              node.x + 9,
              node.y + 22,
            );
          }
        }
        context.restore();
      }
    },
    destroy() {
      canvas.remove();
    },
  };
}
