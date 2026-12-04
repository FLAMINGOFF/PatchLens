import { cpp } from "@codemirror/lang-cpp";
import {
  defaultHighlightStyle,
  syntaxHighlighting,
} from "@codemirror/language";
import { MergeView } from "@codemirror/merge";
import { EditorState, StateEffect, StateField } from "@codemirror/state";
import { Decoration, EditorView, lineNumbers } from "@codemirror/view";
import { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import type { Side } from "../cfg/viewport";

const setLinkedLines = StateEffect.define<readonly number[]>();
const linkedLine = Decoration.line({ class: "cfg-linked-line" });
const marks = StateField.define({
  create: () => Decoration.none,
  update(current, transaction) {
    for (const effect of transaction.effects) {
      if (effect.is(setLinkedLines)) {
        const selected = effect.value.filter(
          (number) => number > 0 && number <= transaction.state.doc.lines,
        );
        return Decoration.set(
          selected.map((number) =>
            linkedLine.range(transaction.state.doc.line(number).from),
          ),
          true,
        );
      }
    }
    return current.map(transaction.changes);
  },
  provide: (field) => EditorView.decorations.from(field),
});

function mark(view: EditorView, lines: readonly number[]) {
  const effects: StateEffect<unknown>[] = [setLinkedLines.of(lines)];
  const first = lines.find(
    (number) => number > 0 && number <= view.state.doc.lines,
  );
  if (first !== undefined) {
    effects.push(
      EditorView.scrollIntoView(view.state.doc.line(first).from, {
        y: "nearest",
      }),
    );
  }
  view.dispatch({ effects });
}

export interface CodeSide {
  text: string;
  lines: readonly number[];
  status?: string;
}

export function CodeMerge({
  kind,
  old,
  newer,
}: {
  kind: "instructions" | "pseudocode";
  old: CodeSide;
  newer: CodeSide;
}) {
  const { t } = useTranslation();
  const container = useRef<HTMLDivElement>(null);
  const merge = useRef<MergeView>(null);
  const oldLabel = t(`review.old_${kind}`);
  const newLabel = t(`review.new_${kind}`);
  const { text: oldText, lines: oldLines } = old;
  const { text: newText, lines: newLines } = newer;

  useEffect(() => {
    const parent = container.current;
    if (!parent) return;
    const editor = (doc: string, side: Side, label: string) => ({
      doc,
      extensions: [
        EditorView.editable.of(false),
        EditorState.readOnly.of(true),
        EditorView.editorAttributes.of({ "data-code-side": side }),
        EditorView.contentAttributes.of({ "aria-label": label, tabindex: "0" }),
        lineNumbers(),
        marks,
        ...(kind === "pseudocode"
          ? [cpp(), syntaxHighlighting(defaultHighlightStyle)]
          : []),
      ],
    });
    const instance = new MergeView({
      parent,
      a: editor(oldText, "old", oldLabel),
      b: editor(newText, "new", newLabel),
    });
    merge.current = instance;
    return () => {
      instance.destroy();
      merge.current = null;
    };
  }, [kind, newLabel, newText, oldLabel, oldText]);

  useEffect(() => {
    if (!merge.current) return;
    mark(merge.current.a, oldLines);
    mark(merge.current.b, newLines);
  }, [kind, newLabel, newLines, newText, oldLabel, oldLines, oldText]);

  return (
    <div className="review-code" data-merge-kind={kind}>
      <div className="review-code-headings">
        <div>
          <strong>{oldLabel}</strong>
          {old.status && <span>{old.status}</span>}
        </div>
        <div>
          <strong>{newLabel}</strong>
          {newer.status && <span>{newer.status}</span>}
        </div>
      </div>
      <div ref={container} className="review-editor-host" />
    </div>
  );
}
