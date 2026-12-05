import type { CfgFocus } from "../cfg/CfgView";
import type { CfgResponse } from "../cfg/graph";
import { waitCursor } from "../sessionApi";
import type { CursorEvent } from "../sessionApi";

/** The block of a cursor move from a disassembler, if it is in this graph. */
export function cursorFocus(
  cursor: CursorEvent,
  cfg: CfgResponse,
): CfgFocus | undefined {
  if (cursor.match_id !== cfg.match_id) return undefined;
  for (const target of cursor.targets) {
    const block = cfg[target.side]?.blocks.find(
      (item) => item.start_rva <= target.rva && target.rva < item.end_rva,
    );
    if (block) return { side: target.side, block: block.id };
  }
  return undefined;
}

/**
 * Long-poll cursor moves until `signal` aborts, and pass on the moves that a
 * disassembler made inside a function relation. Moves already made when this
 * starts are skipped.
 */
export async function followCursor(
  token: string,
  signal: AbortSignal,
  onMove: (event: CursorEvent) => void,
  { wait = 20, retryMs = 2000 }: { wait?: number; retryMs?: number } = {},
): Promise<void> {
  let after = 0;
  try {
    after = (await waitCursor(0, 0, token, signal))?.seq ?? 0;
  } catch {
    if (signal.aborted) return;
  }
  while (!signal.aborted) {
    let event: CursorEvent | null;
    try {
      event = await waitCursor(after, wait, token, signal);
    } catch {
      if (signal.aborted) return;
      await new Promise((resolve) => setTimeout(resolve, retryMs));
      continue;
    }
    if (!event || signal.aborted || event.seq <= after) continue;
    after = event.seq;
    if (event.source !== "web" && event.match_id !== null) onMove(event);
  }
}
