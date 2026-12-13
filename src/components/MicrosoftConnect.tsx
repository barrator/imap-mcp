"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";

/** Reads a JSON reply; a non-JSON one (an HTML error page) becomes a readable error. */
async function readJson(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error(`Server error ${res.status}: ${text.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 200) || res.statusText}`);
  }
}

type Flow = { flowId: string; userCode: string; verificationUri: string; expiresIn: number; interval: number };

/**
 * Connects a personal Microsoft mailbox (Outlook.com, Hotmail, Live) with the
 * OAuth device-code flow: the user opens microsoft.com/link, types the code
 * and signs in; this component polls until the server has the tokens.
 * Without accountId it creates a new account; with it, it reconnects one.
 */
export function MicrosoftConnect({ accountId }: { accountId?: string }) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [label, setLabel] = useState("");
  const [fromName, setFromName] = useState("");
  const [flow, setFlow] = useState<Flow | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  async function start(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const body = accountId ? { accountId } : { email, label: label || email, fromName: fromName || null };
      const res = await fetch("/api/accounts/microsoft/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await readJson(res);
      if (!res.ok) throw new Error(typeof data.error === "string" ? data.error : "Invalid input");
      setFlow(data as unknown as Flow);
      schedulePoll(data as unknown as Flow);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  function schedulePoll(f: Flow) {
    timer.current = setTimeout(() => void poll(f), Math.max(f.interval, 3) * 1000);
  }

  async function poll(f: Flow) {
    try {
      const res = await fetch("/api/accounts/microsoft/poll", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ flowId: f.flowId }),
      });
      const data = await readJson(res);
      if (data.status === "pending") return schedulePoll(f);
      setBusy(false);
      setFlow(null);
      if (data.status === "done") {
        setDone(true);
        if (accountId) router.refresh();
        else router.push(`/accounts/${data.id}`);
        return;
      }
      setError(typeof data.error === "string" ? data.error : "Sign-in failed");
    } catch (err) {
      setBusy(false);
      setFlow(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <h3 style={{ marginBottom: 8 }}>
        {accountId ? "Microsoft sign-in" : "Outlook.com / Hotmail / Live (Microsoft sign-in)"}
      </h3>
      <p className="muted" style={{ fontSize: 13, marginBottom: 12 }}>
        {accountId
          ? "This account signs in with Microsoft OAuth. Reconnect it if Microsoft stops accepting the stored sign-in."
          : "Personal Microsoft mailboxes refuse passwords over IMAP and SMTP. Connect one here instead of using the form below."}
      </p>

      {flow ? (
        <div>
          <p style={{ marginBottom: 8 }}>
            Open{" "}
            <a href={flow.verificationUri} target="_blank" rel="noreferrer">
              {flow.verificationUri}
            </a>{" "}
            and enter this code, then sign in with the mailbox&apos;s Microsoft account:
          </p>
          <p style={{ fontSize: 28, fontFamily: "monospace", letterSpacing: 4, marginBottom: 8 }}>{flow.userCode}</p>
          <p className="muted" style={{ fontSize: 13 }}>Waiting for sign-in… This page updates by itself.</p>
        </div>
      ) : done ? (
        <p>Connected.</p>
      ) : (
        <form onSubmit={start}>
          {!accountId && (
            <>
              <div className="field">
                <label>Email address</label>
                <input
                  className="input"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="someone@hotmail.com"
                  required
                />
              </div>
              <div className="field">
                <label>
                  Label <span className="hint">(optional)</span>
                </label>
                <input className="input" value={label} onChange={(e) => setLabel(e.target.value)} />
              </div>
              <div className="field">
                <label>
                  Display name <span className="hint">(optional — shown as the sender)</span>
                </label>
                <input className="input" value={fromName} onChange={(e) => setFromName(e.target.value)} />
              </div>
            </>
          )}
          <button className="btn" type="submit" disabled={busy}>
            {accountId ? "Reconnect with Microsoft" : "Connect with Microsoft"}
          </button>
        </form>
      )}
      {error && (
        <p className="error" style={{ marginTop: 8 }}>
          {error}
        </p>
      )}
    </div>
  );
}
