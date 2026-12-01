import "server-only";
import * as client from "openid-client";
import { env } from "./env";

export const redirectUri = () => `${env("APP_URL")}/auth/callback`;

export function oidcConfig() {
  const issuer = new URL(env("OIDC_ISSUER"));
  // HTTP hanya diizinkan untuk Keycloak lokal di mode development.
  const insecure = issuer.protocol === "http:" && issuer.hostname === "127.0.0.1";
  return client.discovery(issuer, env("OIDC_CLIENT_ID"), env("OIDC_CLIENT_SECRET"), undefined,
    insecure ? { execute: [client.allowInsecureRequests] } : undefined);
}
