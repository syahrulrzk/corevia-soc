import { NextResponse, type NextRequest } from "next/server";
import * as client from "openid-client";
import { audit, withContext } from "@/lib/server/db";
import { env } from "@/lib/server/env";
import { oidcConfig, redirectUri } from "@/lib/server/oidc";
import { cookieOptions, createSession, FLOW_COOKIE, redis, SESSION_COOKIE } from "@/lib/server/session";

export async function GET(request: NextRequest) {
  const fail = () => {
    const response = NextResponse.redirect(new URL("/login?error=1", env("APP_URL")));
    response.cookies.delete(FLOW_COOKIE);
    return response;
  };
  // Dibaca di luar try agar sinyal internal Next (prerender) tidak tertangkap.
  const flowId = request.cookies.get(FLOW_COOKIE)?.value;
  try {
    // getdel: state hanya bisa dipakai sekali.
    const raw = flowId ? await redis().getdel(`corevia:flow:${flowId}`) : null;
    if (!raw) return fail();
    const flow = JSON.parse(raw) as { verifier: string; state: string; nonce: string };

    const current = new URL(redirectUri());
    current.search = request.nextUrl.search;
    const tokens = await client.authorizationCodeGrant(await oidcConfig(), current, {
      pkceCodeVerifier: flow.verifier,
      expectedState: flow.state,
      expectedNonce: flow.nonce,
      idTokenExpected: true,
    });
    const subject = tokens.claims()?.sub;
    if (!subject) return fail();

    // Hanya user yang sudah terdaftar di COREVIA yang boleh masuk.
    const user = await withContext({ subject }, async (db) =>
      (await db.query<{ id: string; username: string }>("SELECT id, username FROM users WHERE oidc_subject = $1", [subject])).rows[0]);
    if (!user) return fail();

    const session = await createSession({
      userId: user.id, username: user.username, refreshToken: tokens.refresh_token,
      accessToken: tokens.access_token, accessExpiresAt: Date.now() + (tokens.expires_in ?? 60) * 1000,
    });
    await audit(user.id, "auth.login");
    const response = NextResponse.redirect(new URL("/dashboard", env("APP_URL")));
    response.cookies.set(SESSION_COOKIE, session.token, cookieOptions(session.maxAge));
    response.cookies.delete(FLOW_COOKIE);
    return response;
  } catch (error) {
    console.error("auth callback gagal:", error instanceof Error ? error.message : "unknown");
    return fail();
  }
}
