import {
  Application,
  BitmapText,
  Container,
  Graphics,
  Rectangle,
  Sprite,
} from "pixi.js";
import type { WebGLRenderer } from "pixi.js";
import "pixi.js/unsafe-eval";
import type { LaidOutGraph, LaidOutNode, Point } from "./graph";
import { graphLines } from "./renderer";
import type { GraphRenderer, Palette } from "./renderer";
import { arrowHead, hexRva, sideBlocks } from "./viewport";
import type { Side, Size, Viewport } from "./viewport";

function trail(graphics: Graphics, points: Point[]) {
  if (!points.length) return;
  graphics.moveTo(points[0].x, points[0].y);
  for (const point of points.slice(1)) graphics.lineTo(point.x, point.y);
}

function placeholder(graphics: Graphics, node: LaidOutNode) {
  const { x, y, width, height } = node;
  for (let offset = 0; offset < width; offset += 8) {
    const end = Math.min(offset + 4, width);
    graphics.moveTo(x + offset, y).lineTo(x + end, y);
    graphics.moveTo(x + offset, y + height).lineTo(x + end, y + height);
  }
  for (let offset = 0; offset < height; offset += 8) {
    const end = Math.min(offset + 4, height);
    graphics.moveTo(x, y + offset).lineTo(x, y + end);
    graphics.moveTo(x + width, y + offset).lineTo(x + width, y + end);
  }
}

function createPane(
  app: Application<WebGLRenderer>,
  graph: LaidOutGraph,
  side: Side,
  colors: Palette,
  overviewFrame: Rectangle,
  overviewResolution: number,
) {
  const clip = new Graphics();
  const pane = new Container();
  const world = new Container({ isRenderGroup: true });
  const geometry = new Container();
  app.stage.addChild(clip, pane);
  pane.mask = clip;
  pane.addChild(world);

  const paths = new Graphics();
  const lines = graphLines(graph, side, colors);
  for (const color of new Set(lines.map((line) => line.color))) {
    for (const line of lines) {
      if (line.color !== color) continue;
      for (const section of line.sections) {
        trail(paths, section);
        trail(paths, arrowHead(section) ?? []);
      }
    }
    paths.stroke({ color, width: 1.7 });
  }
  geometry.addChild(paths);

  const missing = new Graphics();
  const labels = new Container();
  labels.visible = false;
  for (const [status, style] of Object.entries(colors.node)) {
    const boxes = new Graphics();
    for (const node of graph.nodes) {
      if (status !== node.status) continue;
      const first = sideBlocks(node, side)[0];
      if (!first) {
        placeholder(missing, node);
        continue;
      }
      boxes.rect(node.x, node.y, node.width, node.height);
      const label = new BitmapText({
        text: `${style.mark}  ${hexRva(first.start_rva)}`,
        style: { fontFamily: "monospace", fontSize: 15, fill: colors.label },
      });
      label.position.set(node.x + 10, node.y + 11);
      labels.addChild(label);
    }
    boxes.fill(style.fill).stroke({ color: style.stroke, width: 1.5 });
    geometry.addChild(boxes);
  }
  missing.stroke({ color: colors.placeholder, width: 1.5 });
  geometry.addChild(missing);
  // Keep a full-graph render texture at overview scales. Detailed views use
  // the vector scene again as soon as its cached resolution would blur.
  const overview = new Sprite(
    app.renderer.generateTexture({
      target: geometry,
      frame: overviewFrame,
      resolution: overviewResolution,
      antialias: true,
    }),
  );
  geometry.visible = false;
  const highlight = new Graphics();
  world.addChild(geometry, overview, labels, highlight);
  return { clip, world, geometry, overview, labels, highlight };
}

export async function createPixiRenderer(
  host: HTMLElement,
  graph: LaidOutGraph,
  colors: Palette,
): Promise<GraphRenderer> {
  const app = new Application<WebGLRenderer>();
  await app.init({
    preference: ["webgl"],
    autoStart: false,
    width: 1,
    height: 1,
    backgroundColor: colors.paper,
    backgroundAlpha: 1,
    antialias: false,
    autoDensity: true,
    resolution: Math.min(window.devicePixelRatio || 1, 2),
    failIfMajorPerformanceCaveat: false,
    eventFeatures: {
      move: false,
      globalMove: false,
      click: false,
      wheel: false,
    },
  });
  const nativeResolution = app.renderer.resolution;
  const frame = new Rectangle(
    0,
    0,
    Math.ceil(graph.width),
    Math.ceil(graph.height),
  );
  const maxOverviewSize = 2048;
  const overviewResolution = Math.min(
    nativeResolution,
    maxOverviewSize / frame.width,
    maxOverviewSize / frame.height,
  );
  const panes = [
    createPane(app, graph, "old", colors, frame, overviewResolution),
    createPane(app, graph, "new", colors, frame, overviewResolution),
  ];
  let overviewValid = true;
  app.canvas.addEventListener(
    "webglcontextlost",
    () => {
      overviewValid = false;
    },
    { once: true },
  );
  const byId = new Map(graph.nodes.map((node) => [node.id, node]));
  let previousSize: Size | undefined;
  let previousSelection: string | null = null;
  let labelsVisible = false;
  let overviewVisible = true;
  let previousView: Viewport | undefined;
  let idleFrame: number | undefined;
  host.append(app.canvas);
  host.dataset.cfgRenderer = "webgl";

  function paint(
    size: Size,
    view: Viewport,
    selected: string | null,
    moving: boolean,
  ) {
    if (app.renderer.gl.isContextLost()) return;
    const showOverview =
      overviewValid && view.scale * nativeResolution <= overviewResolution;
    // Reduce overview rendering cost while moving, including when a narrow pane is
    // already under the pixel budget. Idle and detail frames stay at native
    // resolution without changing graph coordinates.
    const resolution =
      moving && showOverview
        ? Math.min(
            nativeResolution * 0.7,
            Math.sqrt(170_000 / (size.width * size.height)),
          )
        : nativeResolution;
    if (previousSize !== size || app.renderer.resolution !== resolution) {
      app.renderer.resize(size.width, size.height, resolution);
    }
    if (previousSize !== size) {
      for (const [index, pane] of panes.entries()) {
        const offset = index === 0 ? 0 : size.newOffset;
        pane.clip
          .clear()
          .rect(offset, 0, size.paneWidth, size.height)
          .fill(0xffffff);
      }
      previousSize = size;
    }
    const selectionChanged = previousSelection !== selected;
    const node = selectionChanged && selected ? byId.get(selected) : undefined;
    const showLabels = view.scale >= 0.35;
    for (const [index, pane] of panes.entries()) {
      pane.world.position.set(
        (index === 0 ? 0 : size.newOffset) + view.x,
        view.y,
      );
      pane.world.scale.set(view.scale);
      if (showLabels !== labelsVisible) pane.labels.visible = showLabels;
      if (showOverview !== overviewVisible) {
        pane.geometry.visible = !showOverview;
        pane.overview.visible = showOverview;
      }
      if (selectionChanged) {
        pane.highlight.clear();
        if (node) {
          pane.highlight
            .rect(node.x - 1, node.y - 1, node.width + 2, node.height + 2)
            .stroke({ color: colors.selected, width: 3 });
        }
      }
    }
    labelsVisible = showLabels;
    overviewVisible = showOverview;
    previousSelection = selected;
    app.render();
    host.dispatchEvent(new CustomEvent("cfg:frame", { detail: { ...view } }));
  }

  return {
    draw(size, view, selected) {
      const moving =
        idleFrame !== undefined ||
        (previousView !== undefined &&
          (view.x !== previousView.x ||
            view.y !== previousView.y ||
            view.scale !== previousView.scale));
      previousView = view;
      window.clearTimeout(idleFrame);
      paint(size, view, selected, moving);
      if (moving) {
        idleFrame = window.setTimeout(() => {
          idleFrame = undefined;
          paint(size, view, selected, false);
        }, 150);
      }
    },
    destroy() {
      window.clearTimeout(idleFrame);
      const textures = panes.map((pane) => pane.overview.texture);
      app.destroy({ removeView: true }, { children: true });
      for (const texture of textures) texture.destroy(true);
    },
  };
}
