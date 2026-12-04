import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { KeyboardEvent, PointerEvent } from "react";
import { useTranslation } from "react-i18next";
import { buildUnionGraph, layoutUnionGraph } from "./graph";
import type {
  BlockID,
  BlockStatus,
  CfgBlock,
  CfgResponse,
  LaidOutGraph,
  LaidOutNode,
  Point,
} from "./graph";
import { createCanvasRenderer, darkGraphTheme, palette } from "./renderer";
import type { GraphRenderer } from "./renderer";
import {
  arrowHead,
  fitViewport,
  hexRva,
  nodeAt,
  sideBlocks,
  sides,
  zoomViewport,
} from "./viewport";
import type { Side, Size, Viewport } from "./viewport";
import "./cfg.css";

const marks = {
  added: "+",
  removed: "−",
  modified: "~",
  unchanged: "=",
} as const;

export interface CfgSelection {
  id: string;
  status: BlockStatus;
  old: readonly CfgBlock[];
  new: readonly CfgBlock[];
}

export interface CfgFocus {
  side: Side;
  block: BlockID;
}

interface CfgViewProps {
  cfg: CfgResponse;
  focus?: CfgFocus;
  onSelection?: (selection: CfgSelection) => void;
}

interface Drag extends Point {
  id: number;
  viewport: Viewport;
  moved: boolean;
}

function BlockTitle({ node, side }: { node: LaidOutNode; side: Side }) {
  const { t } = useTranslation();
  const blocks = sideBlocks(node, side);
  const first = blocks[0];
  if (!first) return t("cfg.absent");
  return (
    <>
      <code>{hexRva(first.start_rva)}</code>
      <span>
        {blocks.length > 1
          ? t("cfg.folded", { count: blocks.length })
          : t(`cfg.${node.status}`)}
      </span>
    </>
  );
}

function SideGraph({
  layout,
  side,
  selected,
  onSelect,
  onNodeFocus,
}: {
  layout: LaidOutGraph;
  side: Side;
  selected: string | null;
  onSelect: (id: string) => void;
  onNodeFocus: (node: LaidOutNode) => void;
}) {
  return (
    <div className="cfg-world">
      <svg
        className="cfg-edges"
        width={layout.width}
        height={layout.height}
        aria-hidden="true"
      >
        {layout.edges
          .filter((edge) => edge[side])
          .map((edge) => {
            const status =
              edge.old && edge.new
                ? "unchanged"
                : side === "old"
                  ? "removed"
                  : "added";
            return (
              <g key={edge.id} className={`cfg-edge cfg-${status}`}>
                {edge.sections.map((section, index) => (
                  <g key={index}>
                    <polyline
                      points={section.map(({ x, y }) => `${x},${y}`).join(" ")}
                    />
                    <polyline
                      points={arrowHead(section)
                        ?.map(({ x, y }) => `${x},${y}`)
                        .join(" ")}
                    />
                  </g>
                ))}
              </g>
            );
          })}
      </svg>
      {layout.nodes.map((node) => {
        const style = {
          left: node.x,
          top: node.y,
          width: node.width,
          height: node.height,
        };
        const blocks = sideBlocks(node, side);
        const common = {
          style,
          "data-cfg-node": node.id,
          "data-selected": node.id === selected,
        };
        return blocks.length ? (
          <button
            key={node.id}
            {...common}
            className={`cfg-node cfg-${node.status}`}
            type="button"
            data-block-id={blocks[0].id}
            aria-pressed={node.id === selected}
            onClick={() => onSelect(node.id)}
            onFocus={(event) => {
              if (event.currentTarget.matches(":focus-visible"))
                onNodeFocus(node);
            }}
          >
            <span className="cfg-node-mark" aria-hidden="true">
              {marks[node.status]}
            </span>
            <span className="cfg-node-label">
              <BlockTitle node={node} side={side} />
            </span>
          </button>
        ) : (
          <div
            key={node.id}
            {...common}
            data-placeholder="true"
            className="cfg-node cfg-placeholder"
            aria-hidden="true"
          />
        );
      })}
    </div>
  );
}

function GraphStage({
  layout,
  cfg,
  large,
  focus,
  onSelection,
}: CfgViewProps & {
  layout: LaidOutGraph;
  large: boolean;
}) {
  const { t } = useTranslation();
  const headingId = useId();
  const root = useRef<HTMLDivElement>(null);
  const host = useRef<HTMLDivElement>(null);
  const size = useRef<Size | null>(null);
  const view = useRef<Viewport | null>(null);
  const frame = useRef<number | null>(null);
  const renderer = useRef<GraphRenderer | undefined>(undefined);
  const drag = useRef<Drag | null>(null);
  const didPan = useRef(false);
  const selection = useRef<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [renderMode, setRenderMode] = useState(large ? "loading" : "dom");
  const selectedNode = layout.nodes.find((node) => node.id === selected);
  const changedNodes = layout.nodes
    .filter((node) => node.status !== "unchanged")
    .sort((a, b) => a.y - b.y || a.x - b.x);

  const draw = useCallback(() => {
    if (frame.current !== null) return;
    frame.current = requestAnimationFrame(() => {
      frame.current = null;
      const element = root.current;
      if (!element || !view.current || !size.current) return;
      if (renderer.current) {
        renderer.current.draw(size.current, view.current, selection.current);
      } else {
        const { x, y, scale } = view.current;
        element.style.setProperty(
          "--cfg-transform",
          `translate(${x}px, ${y}px) scale(${scale})`,
        );
      }
    });
  }, []);

  useEffect(() => {
    const element = root.current;
    const oldPane = element?.querySelector<HTMLElement>(
      "[data-cfg-side='old']",
    );
    const newPane = element?.querySelector<HTMLElement>(
      "[data-cfg-side='new']",
    );
    if (!element || !oldPane || !newPane) return;
    function resize() {
      if (!element || !oldPane || !newPane) return;
      const bounds = element.getBoundingClientRect();
      const paneWidth = oldPane.getBoundingClientRect().width;
      if (!paneWidth || !bounds.height) return;
      const next: Size = {
        width: bounds.width,
        height: bounds.height,
        paneWidth,
        newOffset: newPane.getBoundingClientRect().left - bounds.left,
      };
      if (
        size.current?.width === next.width &&
        size.current.height === next.height
      )
        return;
      const previous = size.current;
      size.current = next;
      if (!view.current || !previous) {
        view.current = fitViewport(layout, next);
      } else {
        view.current = {
          ...view.current,
          x: view.current.x + (next.paneWidth - previous.paneWidth) / 2,
          y: view.current.y + (next.height - previous.height) / 2,
        };
      }
      draw();
    }
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(element);
    return () => {
      observer.disconnect();
      if (frame.current !== null) cancelAnimationFrame(frame.current);
      frame.current = null;
    };
  }, [layout, draw]);

  useEffect(() => {
    const element = host.current;
    if (!large || !element) return;
    const colors = palette(darkGraphTheme());
    let cancelled = false;
    async function startRendering(target: HTMLElement) {
      let instance: GraphRenderer | undefined;
      try {
        const { createPixiRenderer } = await import("./pixiRenderer");
        if (cancelled) return;
        instance = await createPixiRenderer(target, layout, colors);
      } catch {
        if (!cancelled) instance = createCanvasRenderer(target, layout, colors);
      }
      if (cancelled) {
        instance?.destroy();
        return;
      }
      renderer.current = instance;
      setRenderMode(instance ? "canvas" : "dom");
      draw();
    }
    void startRendering(element);
    return () => {
      cancelled = true;
      renderer.current?.destroy();
      renderer.current = undefined;
    };
  }, [large, layout, draw]);

  const zoom = useCallback(
    (factor: number, anchor?: Point) => {
      if (!view.current || !size.current) return;
      const { paneWidth, height } = size.current;
      const minimum = Math.min(
        0.03,
        fitViewport(layout, size.current).scale / 2,
      );
      view.current = zoomViewport(
        view.current,
        anchor ?? { x: paneWidth / 2, y: height / 2 },
        factor,
        minimum,
      );
      draw();
    },
    [layout, draw],
  );

  useEffect(() => {
    const element = root.current;
    if (!element) return;
    function wheel(event: WheelEvent) {
      const bounds = element?.getBoundingClientRect();
      if (!bounds || !size.current) return;
      event.preventDefault();
      const x = event.clientX - bounds.left;
      const offset = x >= size.current.newOffset ? size.current.newOffset : 0;
      const delta =
        event.deltaY *
        (event.deltaMode === 1
          ? 16
          : event.deltaMode === 2
            ? size.current.height
            : 1);
      zoom(Math.exp(-Math.max(-300, Math.min(300, delta)) * 0.002), {
        x: x - offset,
        y: event.clientY - bounds.top,
      });
    }
    element.addEventListener("wheel", wheel, { passive: false });
    return () => element.removeEventListener("wheel", wheel);
  }, [zoom]);

  const select = useCallback(
    (id: string) => {
      selection.current = id;
      setSelected(id);
      const node =
        onSelection && layout.nodes.find((candidate) => candidate.id === id);
      if (node && onSelection) {
        onSelection({
          id,
          status: node.status,
          old: node.oldBlocks,
          new: node.newBlocks,
        });
      }
      draw();
    },
    [draw, layout.nodes, onSelection],
  );

  const reveal = useCallback(
    (node: LaidOutNode) => {
      const current = view.current;
      const bounds = size.current;
      if (!current || !bounds) return;
      if (
        current.x + node.x * current.scale >= 0 &&
        current.y + node.y * current.scale >= 0 &&
        current.x + (node.x + node.width) * current.scale <= bounds.paneWidth &&
        current.y + (node.y + node.height) * current.scale <= bounds.height
      )
        return;
      view.current = {
        ...current,
        x: bounds.paneWidth / 2 - (node.x + node.width / 2) * current.scale,
        y: bounds.height / 2 - (node.y + node.height / 2) * current.scale,
      };
      draw();
    },
    [draw],
  );

  useEffect(() => {
    if (!focus) return;
    const node = layout.nodes.find((candidate) =>
      sideBlocks(candidate, focus.side).some(
        (block) => block.id === focus.block,
      ),
    );
    if (node) {
      select(node.id);
      reveal(node);
    }
  }, [focus, layout.nodes, select, reveal]);

  function moveSelection(step: number) {
    if (!changedNodes.length) return;
    const current = changedNodes.findIndex(
      (node) => node.id === selection.current,
    );
    const next =
      current === -1
        ? step > 0
          ? 0
          : changedNodes.length - 1
        : (current + step + changedNodes.length) % changedNodes.length;
    select(changedNodes[next].id);
    reveal(changedNodes[next]);
  }

  function fit() {
    if (!size.current) return;
    view.current = fitViewport(layout, size.current);
    draw();
  }

  function pan(dx: number, dy: number) {
    if (!view.current) return;
    view.current = {
      ...view.current,
      x: view.current.x + dx,
      y: view.current.y + dy,
    };
    draw();
  }

  function keyboard(event: KeyboardEvent) {
    switch (event.key) {
      case "Home":
        fit();
        break;
      case "+":
      case "=":
        zoom(1.25);
        break;
      case "-":
        zoom(0.8);
        break;
      case "ArrowLeft":
        pan(-36, 0);
        break;
      case "ArrowRight":
        pan(36, 0);
        break;
      case "ArrowUp":
        pan(0, -36);
        break;
      case "ArrowDown":
        pan(0, 36);
        break;
      case "n":
        moveSelection(1);
        break;
      case "p":
        moveSelection(-1);
        break;
      default:
        return;
    }
    event.preventDefault();
  }

  function pointerDown(event: PointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || drag.current || !view.current) return;
    didPan.current = false;
    drag.current = {
      id: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      viewport: view.current,
      moved: false,
    };
  }

  function pointerMove(event: PointerEvent<HTMLDivElement>) {
    const active = drag.current;
    if (!active || active.id !== event.pointerId) return;
    const dx = event.clientX - active.x;
    const dy = event.clientY - active.y;
    if (!active.moved) {
      if (Math.hypot(dx, dy) < 3) return;
      active.moved = true;
      event.currentTarget.setPointerCapture(event.pointerId);
      event.currentTarget.dataset.panning = "true";
    }
    view.current = {
      ...active.viewport,
      x: active.viewport.x + dx,
      y: active.viewport.y + dy,
    };
    draw();
  }

  function endDrag(event: PointerEvent<HTMLDivElement>) {
    const active = drag.current;
    if (!active || active.id !== event.pointerId) return;
    drag.current = null;
    delete event.currentTarget.dataset.panning;
    didPan.current = active.moved;
    if (
      active.moved ||
      event.type !== "pointerup" ||
      renderMode !== "canvas" ||
      !view.current ||
      !size.current
    )
      return;
    const rect = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const side = x >= size.current.newOffset ? "new" : "old";
    const position = x - (side === "new" ? size.current.newOffset : 0);
    if (position < 0 || position > size.current.paneWidth) return;
    const node = nodeAt(layout, view.current, side, {
      x: position,
      y: event.clientY - rect.top,
    });
    if (node) select(node.id);
  }

  return (
    <section
      className="cfg-view"
      data-cfg-view
      data-cfg-node-count={layout.nodes.length}
      aria-labelledby={headingId}
    >
      <div className="cfg-controls">
        <h3 id={headingId}>{t("cfg.title")}</h3>
        <div className="cfg-tools">
          <button
            type="button"
            onClick={() => zoom(0.8)}
            aria-label={t("cfg.zoomOut")}
          >
            −
          </button>
          <button
            type="button"
            onClick={() => zoom(1.25)}
            aria-label={t("cfg.zoomIn")}
          >
            +
          </button>
          <button type="button" onClick={fit}>
            {t("cfg.fit")}
          </button>
          <button
            type="button"
            disabled={!changedNodes.length}
            onClick={() => moveSelection(-1)}
          >
            {t("cfg.previous")}
          </button>
          <button
            type="button"
            disabled={!changedNodes.length}
            onClick={() => moveSelection(1)}
          >
            {t("cfg.next")}
          </button>
        </div>
      </div>
      <div className="cfg-columns">
        {sides.map((side) => {
          const fn = cfg[side]?.function;
          return (
            <div key={side} className="cfg-column-title">
              <strong>{t(`cfg.${side}`)}</strong>
              <code>
                {fn ? (fn.name ?? hexRva(fn.entry_rva)) : t("cfg.absent")}
              </code>
            </div>
          );
        })}
      </div>
      <div
        className="cfg-viewport cfg-columns"
        ref={root}
        data-cfg-viewport
        tabIndex={0}
        role="group"
        aria-label={t("cfg.viewport")}
        onKeyDown={keyboard}
        onPointerDown={pointerDown}
        onPointerMove={pointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        onLostPointerCapture={endDrag}
        onClickCapture={(event) => {
          if (didPan.current && event.detail > 0) {
            didPan.current = false;
            event.preventDefault();
            event.stopPropagation();
          }
        }}
      >
        {sides.map((side) => (
          <div
            key={side}
            className="cfg-pane"
            data-cfg-side={side}
            role="group"
            aria-label={t(`cfg.${side}`)}
          >
            {renderMode === "dom" && (
              <SideGraph
                layout={layout}
                side={side}
                selected={selected}
                onSelect={select}
                onNodeFocus={reveal}
              />
            )}
          </div>
        ))}
        {large && (
          <div className="cfg-canvas-host" ref={host} aria-hidden="true" />
        )}
        {renderMode === "loading" && (
          <p className="cfg-canvas-loading" role="status">
            {t("cfg.loading")}
          </p>
        )}
      </div>
      <ul className="cfg-legend">
        {Object.entries(marks).map(([status, mark]) => (
          <li key={status} className={`cfg-${status}`}>
            <span aria-hidden="true">{mark}</span>
            {t(`cfg.${status}`)}
          </li>
        ))}
      </ul>
      {selectedNode && (
        <div className="cfg-selection" role="status">
          {sides.map((side) => (
            <div key={side}>
              <strong>{t(`cfg.${side}`)}</strong>
              <BlockTitle node={selectedNode} side={side} />
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export function CfgView({ cfg, focus, onSelection }: CfgViewProps) {
  const { t } = useTranslation();
  const [result, setResult] = useState<{
    source: CfgResponse;
    graph: LaidOutGraph | null;
  }>();
  useEffect(() => {
    if (!cfg.view_available) return;
    let cancelled = false;
    void Promise.resolve()
      .then(() => layoutUnionGraph(buildUnionGraph(cfg)))
      .then(
        (graph) => {
          if (!cancelled) setResult({ source: cfg, graph });
        },
        () => {
          if (!cancelled) setResult({ source: cfg, graph: null });
        },
      );
    return () => {
      cancelled = true;
    };
  }, [cfg]);

  if (!cfg.view_available)
    return (
      <p className="cfg-state" role="status">
        {t("cfg.unavailable")}
      </p>
    );
  if (result?.source !== cfg)
    return (
      <p className="cfg-state" role="status">
        {t("cfg.loading")}
      </p>
    );
  if (!result.graph)
    return (
      <p className="cfg-state" role="alert">
        {t("cfg.error")}
      </p>
    );
  if (!result.graph.nodes.length)
    return (
      <p className="cfg-state" role="status">
        {t("cfg.empty")}
      </p>
    );
  const large =
    Math.max(
      result.graph.nodes.length,
      cfg.old?.blocks.length ?? 0,
      cfg.new?.blocks.length ?? 0,
    ) >= 1000;
  return (
    <GraphStage
      key={cfg.match_id}
      layout={result.graph}
      cfg={cfg}
      large={large}
      focus={focus}
      onSelection={onSelection}
    />
  );
}

export default CfgView;
