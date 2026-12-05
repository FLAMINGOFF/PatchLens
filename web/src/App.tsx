import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Candidates } from "./Candidates";
import { CfgDialog } from "./cfg/CfgDialog";
import {
  getCandidates,
  getSession,
  openSession,
  SessionRequestError,
} from "./sessionApi";
import type {
  Candidate,
  CandidateCollection,
  CursorEvent,
  SessionOverview,
} from "./sessionApi";
import { followCursor } from "./review/cursor";
import { noisePercent } from "./noiseRatio";
import { readPreference, savePreference } from "./preferences";

type Theme = "system" | "light" | "dark";
type Operation = "connect" | "open" | "refresh";
type Failure = "authentication" | "connect" | "open" | "load";

const preferenceThemes: readonly Theme[] = ["system", "light", "dark"];
const totals = [
  "pairs",
  "function_matches",
  "changed",
  "function_views",
] as const;
const kinds = ["matched", "added", "removed", "inlined", "extracted", "merged"];

function Overview({ session }: { session: SessionOverview }) {
  const { t, i18n } = useTranslation();
  const format = new Intl.NumberFormat(i18n.language);
  const noise = noisePercent(session.summary.noise_ratio, i18n.language);
  return (
    <section className="overview" aria-labelledby="overview-heading">
      <div className="section-heading">
        <h2 id="overview-heading">{t("overview.title")}</h2>
        <p className="filename">
          <code>{session.name}</code>
        </p>
      </div>
      <dl
        className={
          noise === undefined ? "metrics" : "metrics metrics-with-noise"
        }
      >
        {totals.map((key) => (
          <div key={key}>
            <dt>{t(`overview.${key}`)}</dt>
            <dd>{format.format(session.summary[key])}</dd>
          </div>
        ))}
        {noise !== undefined && (
          <div>
            <dt>{t("noise.label")}</dt>
            <dd data-session-noise aria-describedby="session-noise-description">
              {noise}
            </dd>
          </div>
        )}
      </dl>
      {noise !== undefined && (
        <p id="session-noise-description" className="noise-description">
          {t("noise.overviewExplanation")}
        </p>
      )}
      <dl className="relations">
        {kinds.map((kind) => (
          <div key={kind}>
            <dt>{t(`overview.${kind}`)}</dt>
            <dd>{format.format(session.summary.by_kind[kind] ?? 0)}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

export function App() {
  const { i18n, t } = useTranslation();
  const [theme, setTheme] = useState<Theme>(
    () => readPreference("theme", preferenceThemes) ?? "system",
  );
  const [token, setToken] = useState<string | null>(null);
  const [tokenInput, setTokenInput] = useState("");
  const [path, setPath] = useState("");
  const [session, setSession] = useState<SessionOverview | null>(null);
  const [candidates, setCandidates] = useState<CandidateCollection | null>(
    null,
  );
  const [tableVersion, setTableVersion] = useState(0);
  const [graphCandidate, setGraphCandidate] = useState<Candidate | null>(null);
  const [cursor, setCursor] = useState<CursorEvent | null>(null);
  const [busy, setBusy] = useState<Operation | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const activeRequest = useRef<AbortController | null>(null);

  useEffect(() => {
    document.documentElement.lang = i18n.language;
    savePreference("language", i18n.language);
  }, [i18n.language]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    savePreference("theme", theme);
  }, [theme]);

  useEffect(() => () => activeRequest.current?.abort(), []);

  // While a function is open, follow the disassembler plugins' cursor.
  const following = graphCandidate !== null;
  useEffect(() => {
    if (!token || !following || !candidates) return;
    const controller = new AbortController();
    void followCursor(token, controller.signal, (event) => {
      const match = candidates.items.find(
        (item) => item.match_id === event.match_id,
      );
      if (!match) return;
      setGraphCandidate((current) =>
        current?.match_id === match.match_id ? current : match,
      );
      setCursor(event);
    });
    return () => controller.abort();
  }, [token, following, candidates]);

  function disconnect() {
    activeRequest.current?.abort();
    activeRequest.current = null;
    setToken(null);
    setTokenInput("");
    setPath("");
    setSession(null);
    setCandidates(null);
    setGraphCandidate(null);
    setBusy(null);
    setFailure(null);
  }

  async function load(
    operation: Operation,
    credential: string,
    inputPath?: string,
  ) {
    activeRequest.current?.abort();
    const controller = new AbortController();
    activeRequest.current = controller;
    const signal = controller.signal;
    setBusy(operation);
    setFailure(null);
    let sessionRead = false;
    try {
      const nextSession =
        inputPath === undefined
          ? await getSession(credential, signal)
          : await openSession(inputPath, credential, signal);
      if (signal.aborted) {
        return;
      }
      sessionRead = true;
      setToken(credential);
      setTokenInput("");
      setSession(nextSession);
      setCandidates(null);
      setGraphCandidate(null);
      setTableVersion((version) => version + 1);
      if (inputPath !== undefined) {
        setPath("");
      }
      if (nextSession) {
        const nextCandidates = await getCandidates(credential, signal);
        if (!signal.aborted) {
          setCandidates(nextCandidates);
        }
      }
    } catch (error) {
      if (signal.aborted) {
        return;
      }
      if (error instanceof SessionRequestError && error.status === 401) {
        disconnect();
        setFailure("authentication");
      } else if (sessionRead || operation === "refresh") {
        setFailure("load");
      } else {
        setFailure(operation);
      }
    } finally {
      if (!signal.aborted) {
        activeRequest.current = null;
        setBusy(null);
      }
    }
  }

  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const credential = tokenInput.trim();
    if (credential && !busy) {
      void load("connect", credential);
    }
  }

  function chooseSession(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (token && path.trim() && !busy) {
      void load("open", token, path);
    }
  }

  return (
    <>
      <a className="skip" href="#main">
        {t("skip")}
      </a>
      <header className="app-header">
        <div className="header-inner">
          <h1>
            <span className="brand-mark" aria-hidden="true" />
            PatchLens
          </h1>
          <div className="header-actions">
            <label className="preference">
              <span id="language-label">{t("preferences.language")}</span>
              <select
                aria-labelledby="language-label"
                value={i18n.language}
                onChange={(event) =>
                  void i18n.changeLanguage(event.target.value)
                }
              >
                <option value="en" lang="en">
                  English
                </option>
                <option value="zh-CN" lang="zh-CN">
                  简体中文
                </option>
              </select>
            </label>
            <label className="preference">
              <span id="theme-label">{t("preferences.theme")}</span>
              <select
                aria-labelledby="theme-label"
                value={theme}
                onChange={(event) => setTheme(event.target.value as Theme)}
              >
                {preferenceThemes.map((value) => (
                  <option key={value} value={value}>
                    {t(`preferences.${value}`)}
                  </option>
                ))}
              </select>
            </label>
            {token && (
              <button
                type="button"
                className="button secondary disconnect"
                onClick={disconnect}
              >
                {t("connection.disconnect")}
              </button>
            )}
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1}>
        {token === null ? (
          <section
            className="session-panel connect-panel"
            aria-labelledby="connect-heading"
          >
            <h2 id="connect-heading">{t("connection.title")}</h2>
            <p id="token-instructions" className="muted">
              {t("connection.instructions")}
            </p>
            <form className="local-form" onSubmit={connect}>
              <label>
                <span>{t("connection.token")}</span>
                <input
                  type="password"
                  value={tokenInput}
                  autoComplete="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  aria-describedby="token-instructions"
                  required
                  onChange={(event) => setTokenInput(event.target.value)}
                />
              </label>
              <button
                className="button primary"
                disabled={busy !== null}
                type="submit"
              >
                {t("connection.connect")}
              </button>
            </form>
          </section>
        ) : (
          <section className="session-panel" aria-labelledby="session-heading">
            <h2 id="session-heading">{t("session.title")}</h2>
            <form className="local-form" onSubmit={chooseSession}>
              <label>
                <span>{t("session.path")}</span>
                <input
                  type="text"
                  value={path}
                  autoComplete="off"
                  spellCheck={false}
                  required
                  onChange={(event) => setPath(event.target.value)}
                />
              </label>
              <button
                className="button primary"
                disabled={busy !== null}
                type="submit"
              >
                {t("session.open")}
              </button>
            </form>
          </section>
        )}
        {failure && (
          <div className="request-error" role="alert">
            <p>{t(`errors.${failure}`)}</p>
            {failure === "load" && token && (
              <button
                type="button"
                className="button secondary"
                onClick={() => void load("refresh", token)}
              >
                {t("errors.retry")}
              </button>
            )}
          </div>
        )}
        {busy && (
          <p className="request-status" role="status">
            {t(`status.${busy}`)}
          </p>
        )}
        {session && (
          <>
            <Overview session={session} />
            <section
              aria-labelledby="candidates-heading"
              aria-busy={busy !== null}
              className="candidates"
            >
              <div className="section-heading">
                <h2 id="candidates-heading">{t("candidates.title")}</h2>
              </div>
              {candidates && (
                <Candidates
                  key={tableVersion}
                  candidates={candidates}
                  onOpenCfg={setGraphCandidate}
                  loading={busy !== null}
                />
              )}
            </section>
          </>
        )}
        {graphCandidate && token && (
          <CfgDialog
            key={graphCandidate.match_id}
            candidate={graphCandidate}
            token={token}
            cursor={cursor}
            onClose={() => {
              setGraphCandidate(null);
              setCursor(null);
            }}
          />
        )}
      </main>
    </>
  );
}
