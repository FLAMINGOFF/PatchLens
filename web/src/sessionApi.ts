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
  breakdown: Record<string, number>;
  rules: { rule_id: string }[];
  blocks: { added: number; removed: number; modified: number } | null;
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
  path?: string,
): Promise<T> {
  const headers = new Headers({ Authorization: `Bearer ${token}` });
  const init: RequestInit = {
    headers,
    signal,
    cache: "no-store",
    redirect: "error",
  };
  if (path !== undefined) {
    headers.set("Content-Type", "application/json");
    init.method = "POST";
    init.body = JSON.stringify({ path });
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
  return request<SessionOverview>("/api/session", token, signal, path);
}

export function getCfg(matchId: number, token: string, signal: AbortSignal) {
  return request<CfgResponse>(`/api/functions/${matchId}/cfg`, token, signal);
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
