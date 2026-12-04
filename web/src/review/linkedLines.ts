import type { CfgBlock } from "../cfg/graph";
import { hexRva } from "../cfg/viewport";
import type { InstructionRow, PseudocodeLine } from "../sessionApi";

export function instructionText(rows: readonly InstructionRow[]): string {
  return rows
    .map((row) => `${hexRva(row.rva)}  ${row.text.replace(/[\r\n]+/g, " ")}`)
    .join("\n");
}

export function instructionLines(
  rows: readonly InstructionRow[],
  blocks: readonly CfgBlock[],
): number[] {
  const ids = new Set(blocks.map((block) => block.id));
  return rows.flatMap((row, index) => (ids.has(row.block) ? [index + 1] : []));
}

export function pseudocodeLines(
  spans: readonly PseudocodeLine[],
  blocks: readonly CfgBlock[],
): number[] {
  const lines = new Set<number>();
  for (const span of spans) {
    if (
      span.line >= 1 &&
      span.min_rva <= span.max_rva &&
      blocks.some(
        (block) =>
          span.min_rva < block.end_rva && span.max_rva >= block.start_rva,
      )
    ) {
      lines.add(span.line);
    }
  }
  return [...lines].sort((a, b) => a - b);
}
