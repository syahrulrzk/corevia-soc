import { NextResponse, type NextRequest } from "next/server";
import { audit } from "@/lib/server/db";
import { env } from "@/lib/server/env";
import { oidcConfig } from "@/lib/server/oidc";
import { destroySession, getSession, SESSION_COOKIE } from "@/lib/server/session";

export async function POST(request: NextRequest) {
  if (request.headers.get("origin") !== env("APP_URL")) return new NextResponse(null, { status: 403 });

  const token = request.cookies.get(SESSION_COOKIE)?.value;
  const session = await getSession();
  if (token) await destroySession(token);
  if (session) {
    await audit(session.userId, "auth.logout");
    // Akhiri juga sesi di Keycloak (server ke server).
    const endpoint = (await oidcConfig()).serverMetadata().end_session_endpoint;
    if (endpoint && session.refreshToken) {
      await fetch(endpoint, {
        method: "POST",
        signal: AbortSignal.timeout(5000),
        body: new URLSearchParams({
          client_id: env("OIDC_CLIENT_ID"),
          client_secret: env("OIDC_CLIENT_SECRET"),
          refresh_token: session.refreshToken,
        }),
      }).catch(() => console.error("logout Keycloak gagal"));
    }
  }
  const response = NextResponse.redirect(new URL("/login", env("APP_URL")), 303);
  response.cookies.delete(SESSION_COOKIE);
  return response;
}
