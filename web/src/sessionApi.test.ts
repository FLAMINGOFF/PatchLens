import { afterEach, expect, test, vi } from "vitest";
import { getCandidates, getCfg, getSession, openSession } from "./sessionApi";

const signal = new AbortController().signal;
const session = {
  name: "fixture.pldb",
  summary: {
    schema_version: 1,
    pairs: 1,
    function_matches: 1,
    changed: 1,
    function_views: 1,
    by_kind: { matched: 1 },
  },
};

afterEach(() => vi.unstubAllGlobals());

test("sends the token only in the authorization header and posts the local path as JSON", async () => {
  const fetch = vi.fn().mockResolvedValue(Response.json(session));
  vi.stubGlobal("fetch", fetch);
  const path = "/tmp/synthetic comparisons/fixture.pldb";
  await expect(openSession(path, "test-token", signal)).resolves.toEqual(
    session,
  );
  expect(fetch).toHaveBeenCalledOnce();
  const [url, init] = fetch.mock.lastCall ?? [];
  expect(url).toBe("/api/session");
  expect(init).toMatchObject({
    method: "POST",
    body: JSON.stringify({ path }),
    redirect: "error",
    cache: "no-store",
    signal,
  });
  expect(new Headers(init.headers).get("Authorization")).toBe(
    "Bearer test-token",
  );
  expect(new Headers(init.headers).get("Content-Type")).toBe(
    "application/json",
  );
});

test("treats no active session and failed authentication as distinct results", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 409 }))
      .mockResolvedValueOnce(new Response(null, { status: 401 })),
  );
  await expect(getSession("test-token", signal)).resolves.toBeNull();
  await expect(getSession("test-token", signal)).rejects.toMatchObject({
    status: 401,
  });
});

test("reads only the selected match's stored CFG with bearer authorization", async () => {
  const cfg = {
    match_id: 8,
    view_available: false,
    old: null,
    new: null,
    alignment: { added: [], removed: [], modified: [], unchanged: [] },
  };
  const fetch = vi.fn().mockResolvedValue(Response.json(cfg));
  vi.stubGlobal("fetch", fetch);
  await expect(getCfg(8, "test-token", signal)).resolves.toEqual(cfg);
  const [url, init] = fetch.mock.lastCall ?? [];
  expect(url).toBe("/api/functions/8/cfg");
  expect(init.method).toBeUndefined();
  expect(new Headers(init.headers).get("Authorization")).toBe(
    "Bearer test-token",
  );
});

test("loads every candidate page before filtering or sorting", async () => {
  const first = Array.from({ length: 100 }, (_, id) => ({ match_id: id + 1 }));
  const second = [{ match_id: 101 }];
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({ ranked: true, total: 101, offset: 0, items: first }),
    )
    .mockResolvedValueOnce(
      Response.json({ ranked: true, total: 101, offset: 100, items: second }),
    );
  vi.stubGlobal("fetch", fetch);
  await expect(getCandidates("test-token", signal)).resolves.toEqual({
    ranked: true,
    items: [...first, ...second],
  });
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    "/api/candidates?limit=100&offset=0",
    "/api/candidates?limit=100&offset=100",
  ]);
});

test("fails instead of looping on a missing candidate page", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue(
        Response.json({ ranked: true, total: 1, offset: 0, items: [] }),
      ),
  );
  await expect(getCandidates("test-token", signal)).rejects.toThrow(
    "Candidate pages changed",
  );
});
