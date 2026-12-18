/**
 * Integration test against a running auth-kit server stack (server repo's compose.yaml).
 * Skipped unless AUTH_KIT_INTEGRATION=1. See README → "Integration tests".
 */
import { describe, expect, it } from "vitest";
import { parseHookPayload } from "../src/hooks/index.js";
import { BadSignatureError, createTokenChecker, SUPPORTED_SERVER, WrongAudienceError } from "../src/index.js";

const enabled = process.env.AUTH_KIT_INTEGRATION === "1";
const AUTH_URL = process.env.AUTH_URL ?? "http://localhost:3110";
const BACKEND_URL = process.env.FAKE_BACKEND_URL ?? "http://localhost:3210";
const ISSUER = process.env.JWT_ISSUER ?? AUTH_URL;
// Dev stack default: JWT_AUDIENCE = http://localhost:<BACKEND_PORT>.
const AUDIENCE = process.env.JWT_AUDIENCE ?? new URL(BACKEND_URL).origin;

async function post(path: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return fetch(`${AUTH_URL}/api/auth${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: AUTH_URL, ...headers },
    body: JSON.stringify(body),
  });
}

async function signInAndMintJwt(email = `token-check-${crypto.randomUUID()}@example.com`): Promise<string> {
  const sent = await post("/email-otp/send-verification-otp", { email, type: "sign-in" });
  expect(sent.status, await sent.clone().text()).toBe(200);

  const inbox = (await (await fetch(`${BACKEND_URL}/test/emails?to=${encodeURIComponent(email)}`)).json()) as {
    emails: { type: string; data: { code?: string } }[];
  };
  const code = inbox.emails.find((e) => e.type === "sign-in-code")?.data.code;
  expect(code, "sign-in code from fake-backend").toBeTypeOf("string");

  const signIn = await post("/sign-in/email-otp", { email, otp: code });
  expect(signIn.status, await signIn.clone().text()).toBe(200);
  const session = signIn.headers.get("set-auth-token");
  expect(session, "set-auth-token header").toBeTruthy();

  const tokenRes = await fetch(`${AUTH_URL}/api/auth/token`, { headers: { authorization: `Bearer ${session}` } });
  expect(tokenRes.status).toBe(200);
  return ((await tokenRes.json()) as { token: string }).token;
}

describe.skipIf(!enabled)("against the auth-kit server image", () => {
  it("runs a supported server version", async () => {
    const health = (await (await fetch(`${AUTH_URL}/health`)).json()) as { ok: boolean; version: string };
    expect(health.ok).toBe(true);
    // SUPPORTED_SERVER is ">=0.1.0 <0.2.0": any 0.1.x.
    expect(SUPPORTED_SERVER).toBe(">=0.1.0 <0.2.0");
    expect(health.version).toMatch(/^0\.1\.\d+$/);
  });

  it("verifies a JWT minted by /api/auth/token", async () => {
    const jwt = await signInAndMintJwt();
    const checker = createTokenChecker({ authUrl: AUTH_URL, issuer: ISSUER, audience: AUDIENCE });
    await checker.refreshKeys();
    const { user, claims } = await checker.verifyWithClaims(jwt);
    expect(user.id).toBeTruthy();
    expect(user.email).toMatch(/^token-check-.*@example\.com$/);
    expect(user.emailVerified).toBe(true);
    expect((claims.exp ?? 0) - (claims.iat ?? 0)).toBe(15 * 60);
    // The server contract (docs/contract.md, "JWT claims") allows no claims beyond these.
    const allowed = ["iss", "aud", "sub", "iat", "exp", "email", "email_verified", "name", "org_id", "org_role"];
    expect(Object.keys(claims).filter((k) => !allowed.includes(k))).toEqual([]);
  });

  it("rejects the same JWT for another audience", async () => {
    const jwt = await signInAndMintJwt();
    const checker = createTokenChecker({ authUrl: AUTH_URL, issuer: ISSUER, audience: "https://not-us.test" });
    await expect(checker.verify(jwt)).rejects.toBeInstanceOf(WrongAudienceError);
  });

  it("rejects a real JWT whose payload was changed", async () => {
    const [header, payload, signature] = (await signInAndMintJwt()).split(".");
    const claims = JSON.parse(Buffer.from(payload ?? "", "base64url").toString());
    const forged = Buffer.from(JSON.stringify({ ...claims, sub: "someone-else" })).toString("base64url");
    const checker = createTokenChecker({ authUrl: AUTH_URL, issuer: ISSUER, audience: AUDIENCE });
    await expect(checker.verify(`${header}.${forged}.${signature}`)).rejects.toBeInstanceOf(BadSignatureError);
  });

  it("parses the hook bodies the server really sends", async () => {
    const email = `token-check-${crypto.randomUUID()}@example.com`;
    await signInAndMintJwt(email); // sign-in-code; can-sign-up with email-otp
    // The dev stack sets no MAGIC_LINK_URL / RESET_PASSWORD_URL, so pass an allow-listed web callback.
    const web = process.env.TRUSTED_WEB_ORIGIN ?? "http://localhost:5173";
    expect((await post("/sign-in/magic-link", { email, callbackURL: `${web}/` })).status).toBe(200);
    expect((await post("/request-password-reset", { email, redirectTo: `${web}/reset` })).status).toBe(200);

    const inbox = (await (await fetch(`${BACKEND_URL}/test/emails?to=${encodeURIComponent(email)}`)).json()) as {
      emails: { type: string; to: string; data: unknown }[];
    };
    const types = inbox.emails.map(({ type, to, data }) => parseHookPayload("send-email", { type, to, data }).type);
    expect(new Set(types)).toEqual(new Set(["sign-in-code", "magic-link", "reset-password"]));

    const { checks } = (await (await fetch(`${BACKEND_URL}/test/sign-up-checks`)).json()) as { checks: unknown[] };
    const mine = checks.map((c) => parseHookPayload("can-sign-up", c)).filter((c) => c.email === email);
    expect(mine.map((c) => c.provider)).toContain("email-otp");
  });
});
