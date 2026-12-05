import type { CfgResponse } from "./cfg/graph";

export interface SessionOverview {
  name: string;
  summary: {
    schema_version: number;
    pairs: number;
    function_matches: number;
    changed: number;
    by_kind: Record<string, number>;
    function_views: number;
    noise_ratio?: number | null;
  };
}

export interface Endpoint {
  name: string | null;
  rva: number | null;
}

export interface Candidate {
  rank: number;
  match_id: number;
  old: Endpoint;
  new: Endpoint;
  module?: string | null;
  score: number;
  noise_ratio?: number | null;
  breakdown: Record<string, number>;
  rules: {
    rule_id: string;
    strength?: number;
    evidence?: Record<string, unknown>[];
  }[];
  cwe?: string[];
  blocks: { added: number; removed: number; modified: number } | null;
}

export interface InstructionRow {
  block: string;
  rva: number;
  text: string;
}

export interface PseudocodeLine {
  line: number;
  min_rva: number;
  max_rva: number;
}

export interface PseudocodeSide {
  status: "ok" | "unavailable" | "timeout" | "error";
  text: string | null;
  lines: PseudocodeLine[];
}

export interface SidePair<T> {
  old: T | null;
  new: T | null;
}

export interface PseudocodeResponse extends SidePair<PseudocodeSide> {
  unified: string;
}

export interface CallNode {
  id: string;
  name: string | null;
  rva: number | null;
  depth: number;
}

export interface CallGraph {
  nodes: CallNode[];
  edges: { source: string; target: string }[];
  complete: boolean;
}

export const verdicts = ["undecided", "confirmed", "rejected"] as const;
export type Verdict = (typeof verdicts)[number];
export type AnnotationInput =
  { kind: "note"; value: string } | { kind: "verdict"; value: Verdict };

export interface Annotation {
  id: number;
  target: string;
  kind: string;
  value: string;
  author: string | null;
  created_at: string;
}

export interface CandidateCollection {
  ranked: boolean;
  items: Candidate[];
}

interface CandidatePage extends CandidateCollection {
  total: number;
  offset: number;
}

export class SessionRequestError extends Error {
  constructor(readonly status: number) {
    super(`Session request failed with HTTP ${status}`);
  }
}

async function request<T>(
  url: string,
  token: string,
  signal: AbortSignal,
  post?: { body?: object },
): Promise<T> {
  const headers = new Headers({ Authorization: `Bearer ${token}` });
  const init: RequestInit = {
    headers,
    signal,
    cache: "no-store",
    redirect: "error",
  };
  if (post) {
    init.method = "POST";
    if (post.body) {
      headers.set("Content-Type", "application/json");
      init.body = JSON.stringify(post.body);
    }
  }
  const response = await fetch(url, init);
  if (!response.ok) {
    throw new SessionRequestError(response.status);
  }
  return (await response.json()) as T;
}

export async function getSession(
  token: string,
  signal: AbortSignal,
): Promise<SessionOverview | null> {
  try {
    return await request<SessionOverview>("/api/session", token, signal);
  } catch (error) {
    if (error instanceof SessionRequestError && error.status === 409) {
      return null;
    }
    throw error;
  }
}

export function openSession(path: string, token: string, signal: AbortSignal) {
  return request<SessionOverview>("/api/session", token, signal, {
    body: { path },
  });
}

export function getCfg(matchId: number, token: string, signal: AbortSignal) {
  return request<CfgResponse>(`/api/functions/${matchId}/cfg`, token, signal);
}

export function getInstructions(
  matchId: number,
  token: string,
  signal: AbortSignal,
) {
  return request<SidePair<InstructionRow[]>>(
    `/api/functions/${matchId}/instructions`,
    token,
    signal,
  );
}

export function getPseudocode(
  matchId: number,
  token: string,
  signal: AbortSignal,
) {
  return request<PseudocodeResponse>(
    `/api/functions/${matchId}/pseudocode`,
    token,
    signal,
  );
}

export function resolvePseudocode(
  matchId: number,
  token: string,
  signal: AbortSignal,
) {
  return request<PseudocodeResponse>(
    `/api/functions/${matchId}/pseudocode`,
    token,
    signal,
    {},
  );
}

export function getCallGraph(
  matchId: number,
  hops: number,
  token: string,
  signal: AbortSignal,
) {
  return request<SidePair<CallGraph>>(
    `/api/functions/${matchId}/callgraph?hops=${hops}`,
    token,
    signal,
  );
}

export function getAnnotations(
  matchId: number,
  token: string,
  signal: AbortSignal,
) {
  return request<Annotation[]>(
    `/api/functions/${matchId}/annotations`,
    token,
    signal,
  );
}

export function saveAnnotation(
  matchId: number,
  annotation: AnnotationInput,
  token: string,
  signal: AbortSignal,
) {
  return request<Annotation>(
    `/api/functions/${matchId}/annotations`,
    token,
    signal,
    { body: annotation },
  );
}

export async function getCandidates(
  token: string,
  signal: AbortSignal,
): Promise<CandidateCollection> {
  const items: Candidate[] = [];
  const matchIds = new Set<number>();
  let expectedTotal: number | undefined;
  do {
    const offset = items.length;
    const page = await request<CandidatePage>(
      `/api/candidates?limit=100&offset=${offset}`,
      token,
      signal,
    );
    if (!page.ranked && offset === 0) {
      return { ranked: false, items: [] };
    }
    if (
      !page.ranked ||
      page.offset !== offset ||
      !Number.isSafeInteger(page.total) ||
      page.total < offset + page.items.length ||
      (expectedTotal !== undefined && page.total !== expectedTotal) ||
      (offset < page.total && page.items.length === 0)
    ) {
      throw new Error("Candidate pages changed during loading");
    }
    for (const item of page.items) {
      if (matchIds.has(item.match_id)) {
        throw new Error("Candidate pages contain duplicate matches");
      }
      matchIds.add(item.match_id);
      items.push(item);
    }
    expectedTotal = page.total;
  } while (items.length < expectedTotal);
  return { ranked: true, items };
}

export interface CursorTarget {
  side: "old" | "new";
  sha256: string;
  rva: number;
}

export interface CursorEvent {
  seq: number;
  source: string;
  pair_id: number;
  match_id: number | null;
  targets: CursorTarget[];
}

/** Tell disassembler plugins which blocks the workbench selected. */
export function postCursor(
  matchId: number,
  rvas: { old_rva?: number; new_rva?: number },
  token: string,
  signal: AbortSignal,
) {
  return request<CursorEvent>("/api/link/cursor", token, signal, {
    body: { source: "web", match_id: matchId, ...rvas },
  });
}

/** Wait up to `wait` seconds for a cursor move newer than `after`. */
export async function waitCursor(
  after: number,
  wait: number,
  token: string,
  signal: AbortSignal,
): Promise<CursorEvent | null> {
  const response = await fetch(`/api/link/cursor?after=${after}&wait=${wait}`, {
    headers: new Headers({ Authorization: `Bearer ${token}` }),
    signal,
    cache: "no-store",
    redirect: "error",
  });
  if (response.status === 204) {
    return null;
  }
  if (!response.ok) {
    throw new SessionRequestError(response.status);
  }
  return (await response.json()) as CursorEvent;
}
