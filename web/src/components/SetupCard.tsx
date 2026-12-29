import { useState } from "react";
import { runSetupChecks, type SetupCheck } from "../lib/setupChecks";

const WORD: Record<SetupCheck["state"], string> = { ok: "OK", problem: "Needs attention", unknown: "Not known" };

/** A folded card on the Build page for publishers and admins: what the app needs on this
 * Splunk (roles, KV store, its endpoints loaded, the exchange index), read only when opened
 * and again on Check again. Read-only. */
export function SetupCard({ index, run = runSetupChecks }: { index: string; run?: typeof runSetupChecks }) {
  const [checks, setChecks] = useState<SetupCheck[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const check = () => {
    setBusy(true);
    setError(null);
    run(index)
      .then(setChecks)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(false));
  };
  const problems = checks?.filter((c) => c.state === "problem").length ?? 0;
  return (
    <section className="card" id="build-setup">
      <h2>Setup</h2>
      <details onToggle={(e) => { if ((e.currentTarget as HTMLDetailsElement).open && !checks && !busy) check(); }}>
        <summary>
          <span className="link-like">Check what the app needs on this Splunk</span>{" "}
          {checks && <span className="muted">({problems ? `${problems} need${problems === 1 ? "s" : ""} attention` : "nothing needs attention"})</span>}
        </summary>
        <p className="muted small">Read only, with your own session: roles, the KV store, the app&apos;s endpoints (loaded after a restart) and the exchange index.</p>
        {busy && <p className="muted" role="status">Checking...</p>}
        {error && <p className="error">{error}</p>}
        {checks && (
          <ul className="setup-checks">
            {checks.map((c) => (
              <li key={c.id} data-state={c.state}>
                <strong>{c.label}</strong>: <span className={c.state === "problem" ? "error" : c.state === "ok" ? "" : "muted"}>{WORD[c.state]}</span>. {c.detail}
              </li>
            ))}
          </ul>
        )}
        {checks && <button type="button" className="btn btn-small" onClick={check} disabled={busy}>Check again</button>}
      </details>
    </section>
  );
}
