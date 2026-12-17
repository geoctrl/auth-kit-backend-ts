import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { authMiddleware, optionalAuthMiddleware, wwwAuthenticate } from "../src/hono/index.js";
import { createTokenChecker, MissingTokenError, type TokenChecker, TokenExpiredError } from "../src/index.js";
import { AUDIENCE, ISSUER, MockJwksServer, makeKey, signToken, type TestKey } from "./helpers.js";

let jwks: MockJwksServer;
let key: TestKey;
let checker: TokenChecker;

beforeEach(async () => {
  jwks = await new MockJwksServer().start();
  key = await makeKey();
  jwks.keys = [key.jwk];
  checker = createTokenChecker({ authUrl: jwks.url, issuer: ISSUER, audience: AUDIENCE });
});
afterEach(() => jwks.stop());

function app() {
  return new Hono()
    .get("/me", authMiddleware(checker, { realm: "api" }), (c) => c.json(c.get("authUser")))
    .get("/feed", optionalAuthMiddleware(checker), (c) => c.json({ user: c.get("authUser") }));
}

const bearer = (token: string) => ({ headers: { Authorization: `Bearer ${token}` } });

describe("authMiddleware", () => {
  it("sets authUser for a valid token", async () => {
    const res = await app().request("/me", bearer(await signToken(key)));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ id: "user_123", email: "a@b.com", emailVerified: true, name: "Ada" });
  });

  it("401 with a bare challenge when no token is sent", async () => {
    const res = await app().request("/me");
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api"');
    expect(await res.json()).toEqual({ code: "token_missing", message: "No bearer token" });
  });

  it("401 invalid_token for an expired token", async () => {
    const res = await app().request("/me", bearer(await signToken(key, { expiresIn: -60 })));
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="invalid_token", error_description="Token expired"',
    );
    expect((await res.json()).code).toBe("token_expired");
  });

  it("401 invalid_request for a non-bearer header", async () => {
    const res = await app().request("/me", { headers: { Authorization: "Basic abc" } });
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toContain('error="invalid_request"');
  });

  it("503 without a challenge when the JWKS is down", async () => {
    jwks.mode = 500;
    const res = await app().request("/me", bearer(await signToken(key)));
    expect(res.status).toBe(503);
    expect(res.headers.get("WWW-Authenticate")).toBeNull();
    expect((await res.json()).code).toBe("jwks_unreachable");
  });

  it("uses onError when given", async () => {
    const custom = new Hono().get(
      "/me",
      authMiddleware(checker, { onError: (c, e) => c.text(`nope: ${e.code}`, 418) }),
      (c) => c.text("hi"),
    );
    const res = await custom.request("/me");
    expect(res.status).toBe(418);
    expect(await res.text()).toBe("nope: token_missing");
  });

  it("does not swallow non-token errors", async () => {
    const broken = {
      ...checker,
      verifyRequest: () => Promise.reject(new Error("boom")),
    } as TokenChecker;
    const a = new Hono().get("/me", authMiddleware(broken), (c) => c.text("hi"));
    a.onError((e, c) => c.text(e.message, 500));
    const res = await a.request("/me");
    expect(res.status).toBe(500);
    expect(await res.text()).toBe("boom");
  });
});

describe("optionalAuthMiddleware", () => {
  it("authUser is null without a header", async () => {
    const res = await app().request("/feed");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ user: null });
  });

  it("authUser is set with a valid token", async () => {
    const res = await app().request("/feed", bearer(await signToken(key)));
    expect((await res.json()).user.id).toBe("user_123");
  });

  it("an invalid token is still a 401", async () => {
    const res = await app().request("/feed", bearer(await signToken(key, { expiresIn: -60 })));
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');
  });
});

describe("wwwAuthenticate", () => {
  it("escapes quotes and newlines", () => {
    expect(wwwAuthenticate(new TokenExpiredError('bad "x"\nline'), 'r"1')).toBe(
      'Bearer realm="r\\"1", error="invalid_token", error_description="bad \\"x\\" line"',
    );
  });

  it("is a bare Bearer challenge for a missing token without realm", () => {
    expect(wwwAuthenticate(new MissingTokenError())).toBe("Bearer");
  });
});
