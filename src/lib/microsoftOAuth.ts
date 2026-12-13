import { randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { mailAccounts, type MailAccount } from "@/lib/db/schema";
import { decrypt, encrypt } from "@/lib/crypto";

/**
 * OAuth 2.0 (XOAUTH2) for personal Microsoft accounts (Outlook.com, Hotmail,
 * Live). Microsoft refuses password sign-in on IMAP/SMTP for these mailboxes,
 * so they connect through the device-code flow of an Entra app registration
 * the operator owns (MICROSOFT_CLIENT_ID, "Allow public client flows" = Yes).
 *
 * Sending goes through SMTP (smtp-mail.outlook.com), not Microsoft Graph:
 * since November 2026, Graph sendMail from personal accounts returns 202 and
 * then bounces with 550 5.7.501 AS(130).
 */

export const MICROSOFT_AUTH_TYPE = "oauth_microsoft" as const;

export const OUTLOOK_PERSONAL_SERVERS = {
  imapHost: "outlook.office365.com",
  imapPort: 993,
  imapSecure: true,
  smtpHost: "smtp-mail.outlook.com",
  smtpPort: 587,
  smtpSecure: false, // STARTTLS
} as const;

const SCOPES = [
  "https://outlook.office.com/IMAP.AccessAsUser.All",
  "https://outlook.office.com/SMTP.Send",
  "offline_access",
].join(" ");

function clientId(): string {
  const id = process.env.MICROSOFT_CLIENT_ID?.trim();
  if (!id) {
    throw new Error(
      "MICROSOFT_CLIENT_ID is not set: register an Entra app (personal Microsoft accounts, public client flows on) and put its client ID in .env",
    );
  }
  return id;
}

function authority(): string {
  const tenant = process.env.MICROSOFT_TENANT?.trim() || "consumers";
  return `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0`;
}

export function microsoftOAuthConfigured(): boolean {
  return Boolean(process.env.MICROSOFT_CLIENT_ID?.trim());
}

interface TokenResponse {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
}

async function postForm(url: string, form: Record<string, string>): Promise<TokenResponse & Record<string, unknown>> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form).toString(),
    cache: "no-store",
  });
  return (await res.json()) as TokenResponse & Record<string, unknown>;
}

function describeError(r: TokenResponse): string {
  // Keep only the first line: Entra appends trace and correlation IDs.
  const desc = (r.error_description ?? "").split(/\r?\n/)[0];
  return desc ? `${r.error}: ${desc}` : (r.error ?? "unknown error");
}

/* ------------------------------------------------------------------ */
/* Device-code flow                                                    */
/* ------------------------------------------------------------------ */

interface PendingFlow {
  userId: string;
  deviceCode: string;
  interval: number;
  expiresAt: number;
  nextPollAt: number;
  // What to do once signed in: create a new account, or reconnect one.
  target:
    | { kind: "create"; email: string; label: string; fromName: string | null; isDefault: boolean }
    | { kind: "reconnect"; accountId: string };
}

// Survives Next.js module reloads in dev; one process in production.
const g = globalThis as unknown as { __msPendingFlows?: Map<string, PendingFlow> };
const pendingFlows: Map<string, PendingFlow> = (g.__msPendingFlows ??= new Map());

function prunePending() {
  const now = Date.now();
  for (const [id, f] of pendingFlows) if (f.expiresAt < now) pendingFlows.delete(id);
}

export interface DeviceFlowStart {
  flowId: string;
  userCode: string;
  verificationUri: string;
  expiresIn: number;
  interval: number;
}

export async function startDeviceFlow(
  userId: string,
  target: PendingFlow["target"],
): Promise<DeviceFlowStart> {
  prunePending();
  const r = await postForm(`${authority()}/devicecode`, { client_id: clientId(), scope: SCOPES });
  const deviceCode = r.device_code as string | undefined;
  const userCode = r.user_code as string | undefined;
  if (!deviceCode || !userCode) throw new Error(describeError(r));
  const expiresIn = Number(r.expires_in ?? 900);
  const interval = Number(r.interval ?? 5);
  const flowId = randomBytes(24).toString("base64url");
  pendingFlows.set(flowId, {
    userId,
    deviceCode,
    interval,
    expiresAt: Date.now() + expiresIn * 1000,
    nextPollAt: 0,
    target,
  });
  return {
    flowId,
    userCode,
    verificationUri: String(r.verification_uri ?? "https://microsoft.com/link"),
    expiresIn,
    interval,
  };
}

export type DeviceFlowPoll =
  | { status: "pending" }
  | { status: "done"; target: PendingFlow["target"]; refreshToken: string; accessToken: string; expiresIn: number }
  | { status: "error"; error: string };

/** Polls Microsoft once for the flow (rate-limited to its interval). */
export async function pollDeviceFlow(userId: string, flowId: string): Promise<DeviceFlowPoll> {
  const flow = pendingFlows.get(flowId);
  // Another user's flow ID is reported exactly like an unknown one.
  if (!flow || flow.userId !== userId) return { status: "error", error: "unknown or expired sign-in" };
  if (flow.expiresAt < Date.now()) {
    pendingFlows.delete(flowId);
    return { status: "error", error: "the code expired before sign-in finished" };
  }
  if (Date.now() < flow.nextPollAt) return { status: "pending" };
  flow.nextPollAt = Date.now() + flow.interval * 1000;

  const r = await postForm(`${authority()}/token`, {
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    client_id: clientId(),
    device_code: flow.deviceCode,
  });
  if (r.access_token && r.refresh_token) {
    pendingFlows.delete(flowId);
    return {
      status: "done",
      target: flow.target,
      refreshToken: r.refresh_token,
      accessToken: r.access_token,
      expiresIn: Number(r.expires_in ?? 3600),
    };
  }
  if (r.error === "authorization_pending") return { status: "pending" };
  if (r.error === "slow_down") {
    flow.interval += 5;
    return { status: "pending" };
  }
  pendingFlows.delete(flowId);
  return { status: "error", error: describeError(r) };
}

/* ------------------------------------------------------------------ */
/* Access tokens for IMAP / SMTP                                       */
/* ------------------------------------------------------------------ */

export type OAuthAccountLike = Pick<MailAccount, "id" | "authType" | "oauthRefreshTokenEnc">;

const tokenCache = new Map<string, { token: string; expiresAt: number }>();
const inFlight = new Map<string, Promise<string>>();

export function isMicrosoftOAuth(acc: Pick<MailAccount, "authType">): boolean {
  return acc.authType === MICROSOFT_AUTH_TYPE;
}

/** Remembers a token just obtained (e.g. from the device flow). */
export function primeAccessToken(accountId: string, token: string, expiresIn: number) {
  tokenCache.set(accountId, { token, expiresAt: Date.now() + expiresIn * 1000 });
}

export function forgetAccessToken(accountId: string) {
  tokenCache.delete(accountId);
}

/**
 * Returns a valid access token for the account, refreshing it when it is
 * within a minute of expiry. Microsoft rotates the refresh token on every
 * refresh, so the new one is stored back (encrypted) at once.
 */
export async function getMicrosoftAccessToken(acc: OAuthAccountLike): Promise<string> {
  const cached = tokenCache.get(acc.id);
  if (cached && cached.expiresAt - 60_000 > Date.now()) return cached.token;

  const running = inFlight.get(acc.id);
  if (running) return running;

  const p = (async () => {
    // Re-read the stored refresh token: the copy on `acc` may predate a rotation.
    const [row] = await db
      .select({ enc: mailAccounts.oauthRefreshTokenEnc })
      .from(mailAccounts)
      .where(eq(mailAccounts.id, acc.id))
      .limit(1);
    const enc = row?.enc ?? acc.oauthRefreshTokenEnc;
    if (!enc) throw new Error("This Microsoft account is not connected: reconnect it from its account page");

    const r = await postForm(`${authority()}/token`, {
      grant_type: "refresh_token",
      client_id: clientId(),
      refresh_token: decrypt(enc),
      scope: SCOPES,
    });
    if (!r.access_token) {
      throw new Error(
        `Microsoft refused to refresh the sign-in (${describeError(r)}): reconnect the account from its account page`,
      );
    }
    if (r.refresh_token) {
      await db
        .update(mailAccounts)
        .set({ oauthRefreshTokenEnc: encrypt(r.refresh_token), updatedAt: new Date() })
        .where(eq(mailAccounts.id, acc.id));
    }
    primeAccessToken(acc.id, r.access_token, Number(r.expires_in ?? 3600));
    return r.access_token;
  })();

  inFlight.set(acc.id, p);
  try {
    return await p;
  } finally {
    inFlight.delete(acc.id);
  }
}
