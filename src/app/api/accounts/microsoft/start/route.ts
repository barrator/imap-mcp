import { NextResponse } from "next/server";
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import { db } from "@/lib/db";
import { mailAccounts } from "@/lib/db/schema";
import { getCurrentUserRowId } from "@/lib/auth/clerk";
import { isMicrosoftOAuth, microsoftOAuthConfigured, startDeviceFlow } from "@/lib/microsoftOAuth";

const bodySchema = z.union([
  z.object({
    accountId: z.string().uuid(),
  }),
  z.object({
    email: z.string().email(),
    label: z.string().min(1).max(80),
    fromName: z.string().max(120).optional().nullable(),
    isDefault: z.boolean().optional(),
  }),
]);

/** Starts a Microsoft device-code sign-in, for a new account or to reconnect one. */
export async function POST(req: Request) {
  const userId = await getCurrentUserRowId();
  if (!microsoftOAuthConfigured()) {
    return NextResponse.json({ error: "MICROSOFT_CLIENT_ID is not set on this server" }, { status: 503 });
  }
  const parsed = bodySchema.safeParse(await req.json());
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.format() }, { status: 400 });
  }
  const input = parsed.data;

  let target: Parameters<typeof startDeviceFlow>[1];
  if ("accountId" in input) {
    const [acc] = await db
      .select({ id: mailAccounts.id, authType: mailAccounts.authType })
      .from(mailAccounts)
      .where(and(eq(mailAccounts.id, input.accountId), eq(mailAccounts.userId, userId)))
      .limit(1);
    if (!acc) return NextResponse.json({ error: "not found" }, { status: 404 });
    if (!isMicrosoftOAuth(acc)) {
      return NextResponse.json({ error: "this account signs in with a password" }, { status: 400 });
    }
    target = { kind: "reconnect", accountId: acc.id };
  } else {
    target = {
      kind: "create",
      email: input.email.trim(),
      label: input.label.trim(),
      fromName: input.fromName?.trim() || null,
      isDefault: input.isDefault ?? false,
    };
  }

  try {
    const flow = await startDeviceFlow(userId, target);
    return NextResponse.json(flow);
  } catch (e) {
    return NextResponse.json({ error: e instanceof Error ? e.message : String(e) }, { status: 502 });
  }
}
