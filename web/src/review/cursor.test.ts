import { afterEach, expect, test, vi } from "vitest";
import type { CfgResponse } from "../cfg/graph";
import { postCursor, waitCursor } from "../sessionApi";
import type { CursorEvent } from "../sessionApi";
import { cursorFocus, followCursor } from "./cursor";

afterEach(() => vi.unstubAllGlobals());

const OLD = "a".repeat(64);
const NEW = "b".repeat(64);

function event(seq: number, source: string, rva = 4485): CursorEvent {
  return {
    seq,
    source,
    pair_id: 1,
    match_id: 2,
    targets: [
      { side: "new", sha256: NEW, rva },
      { side: "old", sha256: OLD, rva: 4480 },
    ],
  };
}

const cfg: CfgResponse = {
  match_id: 2,
  view_available: true,
  old: {
    function: { id: 2, name: "case", entry_rva: 4480 },
    blocks: [{ id: "2", start_rva: 4480, end_rva: 4482, n_insns: 1, flags: 1 }],
    edges: [],
  },
  new: {
    function: { id: 2, name: "case", entry_rva: 4480 },
    blocks: [
      { id: "2", start_rva: 4480, end_rva: 4485, n_insns: 2, flags: 1 },
      { id: "3", start_rva: 4485, end_rva: 4487, n_insns: 1, flags: 8 },
    ],
    edges: [],
  },
  alignment: { added: [], removed: [], modified: [], unchanged: [] },
};

test("posts the selected blocks of a match as a web cursor move", async () => {
  const fetch = vi.fn().mockResolvedValue(Response.json(event(1, "web")));
  vi.stubGlobal("fetch", fetch);
  const signal = new AbortController().signal;
  await postCursor(2, { old_rva: 4480, new_rva: 4485 }, "test-token", signal);
  const [url, init] = fetch.mock.lastCall ?? [];
  expect(url).toBe("/api/link/cursor");
  expect(init.method).toBe("POST");
  expect(JSON.parse(init.body)).toEqual({
    source: "web",
    match_id: 2,
    old_rva: 4480,
    new_rva: 4485,
  });
  expect(new Headers(init.headers).get("Authorization")).toBe(
    "Bearer test-token",
  );
});

test("reads no move as null and errors by status", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(Response.json(event(4, "ida-1")))
      .mockResolvedValueOnce(new Response(null, { status: 401 })),
  );
  const signal = new AbortController().signal;
  await expect(waitCursor(3, 20, "t", signal)).resolves.toBeNull();
  await expect(waitCursor(3, 20, "t", signal)).resolves.toMatchObject({
    seq: 4,
  });
  await expect(waitCursor(3, 20, "t", signal)).rejects.toMatchObject({
    status: 401,
  });
});

test("finds the block of a disassembler move on either side", () => {
  expect(cursorFocus(event(1, "ida-1"), cfg)).toEqual({
    side: "new",
    block: "3",
  });
  // The new address is outside the graph, so the old target is used.
  expect(cursorFocus(event(1, "ida-1", 9999), cfg)).toEqual({
    side: "old",
    block: "2",
  });
  expect(cursorFocus({ ...event(1, "ida-1"), match_id: 7 }, cfg)).toBe(
    undefined,
  );
});

test("follows only new moves from disassemblers", async () => {
  const controller = new AbortController();
  const moves: CursorEvent[] = [];
  const answers = [
    event(5, "ida-1"),
    event(6, "web"),
    null,
    event(7, "binja-2"),
  ];
  const fetch = vi.fn(async (url: string) => {
    if (url.includes("wait=0")) return Response.json(event(5, "ida-1"));
    const next = answers.shift();
    if (next === undefined) {
      controller.abort();
      throw new DOMException("aborted", "AbortError");
    }
    return next === null
      ? new Response(null, { status: 204 })
      : Response.json(next);
  });
  vi.stubGlobal("fetch", fetch);
  await followCursor("t", controller.signal, (move) => moves.push(move), {
    wait: 20,
    retryMs: 0,
  });
  // The move made before following started is skipped.
  expect(moves.map((move) => move.seq)).toEqual([7]);
  const urls = fetch.mock.calls.map(([url]) => url);
  expect(urls[0]).toBe("/api/link/cursor?after=0&wait=0");
  expect(urls[1]).toBe("/api/link/cursor?after=5&wait=20");
  expect(urls.at(-1)).toBe("/api/link/cursor?after=7&wait=20");
});
