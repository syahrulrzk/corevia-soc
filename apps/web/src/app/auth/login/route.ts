import { NextResponse, type NextRequest } from "next/server";
import * as client from "openid-client";
import { isLocale, LOCALE_COOKIE } from "@/lib/i18n/dictionaries";
import { env } from "@/lib/server/env";
import { oidcConfig, redirectUri } from "@/lib/server/oidc";
import { cookieOptions, FLOW_COOKIE, newToken, redis } from "@/lib/server/session";

export async function GET(request: NextRequest) {
  // Cookie terikat pada host, jadi login harus dimulai dari APP_URL.
  const app = new URL(env("APP_URL"));
  if (request.headers.get("host") !== app.host) return NextResponse.redirect(new URL("/auth/login", app));

  const verifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  const nonce = client.randomNonce();
  const url = client.buildAuthorizationUrl(await oidcConfig(), {
    redirect_uri: redirectUri(),
    scope: "openid profile",
    code_challenge: await client.calculatePKCECodeChallenge(verifier),
    code_challenge_method: "S256",
    state,
    nonce,
    ui_locales: isLocale(request.cookies.get(LOCALE_COOKIE)?.value) ? request.cookies.get(LOCALE_COOKIE)!.value : "en",
  });

  const flow = newToken();
  await redis().set(`corevia:flow:${flow}`, JSON.stringify({ verifier, state, nonce }), "EX", 600);
  const response = NextResponse.redirect(url);
  response.cookies.set(FLOW_COOKIE, flow, cookieOptions(600));
  return response;
}
