import { NextResponse } from "next/server";
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import { db } from "@/lib/db";
import { mailAccounts } from "@/lib/db/schema";
import { getCurrentUserRowId } from "@/lib/auth/clerk";
import { encrypt } from "@/lib/crypto";
import {
  forgetAccessToken,
  MICROSOFT_AUTH_TYPE,
  OUTLOOK_PERSONAL_SERVERS,
  pollDeviceFlow,
  primeAccessToken,
} from "@/lib/microsoftOAuth";

const bodySchema = z.object({ flowId: z.string().min(1).max(100) });

/**
 * Polls a sign-in started by ../start. Once Microsoft hands over the tokens,
 * the account is created (or its stored sign-in replaced) and its ID returned.
 */
export async function POST(req: Request) {
  const userId = await getCurrentUserRowId();
  const parsed = bodySchema.safeParse(await req.json());
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.format() }, { status: 400 });
  }

  const r = await pollDeviceFlow(userId, parsed.data.flowId);
  if (r.status !== "done") return NextResponse.json(r);

  const refreshTokenEnc = encrypt(r.refreshToken);
  const t = r.target;

  if (t.kind === "reconnect") {
    const [updated] = await db
      .update(mailAccounts)
      .set({ oauthRefreshTokenEnc: refreshTokenEnc, updatedAt: new Date() })
      .where(and(eq(mailAccounts.id, t.accountId), eq(mailAccounts.userId, userId)))
      .returning({ id: mailAccounts.id });
    if (!updated) return NextResponse.json({ status: "error", error: "account no longer exists" });
    forgetAccessToken(updated.id);
    primeAccessToken(updated.id, r.accessToken, r.expiresIn);
    return NextResponse.json({ status: "done", id: updated.id });
  }

  const existing = await db
    .select({ id: mailAccounts.id })
    .from(mailAccounts)
    .where(eq(mailAccounts.userId, userId));
  const isDefault = t.isDefault || existing.length === 0;
  if (t.isDefault) {
    await db.update(mailAccounts).set({ isDefault: false }).where(eq(mailAccounts.userId, userId));
  }

  const [created] = await db
    .insert(mailAccounts)
    .values({
      userId,
      label: t.label,
      email: t.email,
      fromName: t.fromName,
      ...OUTLOOK_PERSONAL_SERVERS,
      imapUser: t.email,
      smtpUser: t.email,
      authType: MICROSOFT_AUTH_TYPE,
      imapPasswordEnc: null,
      smtpPasswordEnc: null,
      oauthRefreshTokenEnc: refreshTokenEnc,
      isDefault,
    })
    .returning({ id: mailAccounts.id });
  primeAccessToken(created.id, r.accessToken, r.expiresIn);
  return NextResponse.json({ status: "done", id: created.id });
}
