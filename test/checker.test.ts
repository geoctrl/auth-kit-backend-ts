import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  BadSignatureError,
  createTokenChecker,
  InvalidClaimsError,
  JwksUnreachableError,
  MalformedTokenError,
  MissingTokenError,
  TokenCheckError,
  type TokenCheckerOptions,
  TokenExpiredError,
  UnknownKeyError,
  WrongAudienceError,
  WrongIssuerError,
} from "../src/index.js";
import { AUDIENCE, ISSUER, MockJwksServer, makeKey, signToken, type TestKey } from "./helpers.js";

let jwks: MockJwksServer;
let key: TestKey;

beforeEach(async () => {
  jwks = await new MockJwksServer().start();
  key = await makeKey("key-1");
  jwks.keys = [key.jwk];
});
afterEach(() => jwks.stop());

function checker(extra: Partial<TokenCheckerOptions> = {}) {
  return createTokenChecker({ authUrl: jwks.url, issuer: ISSUER, audience: AUDIENCE, ...extra } as TokenCheckerOptions);
}

async function rejection(promise: Promise<unknown>): Promise<TokenCheckError> {
  const error = await promise.then(
    () => {
      throw new Error("expected a rejection");
    },
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(TokenCheckError);
  return error as TokenCheckError;
}

describe("valid tokens", () => {
  it("returns the AuthUser", async () => {
    const user = await checker().verify(await signToken(key));
    expect(user).toEqual({ id: "user_123", email: "a@b.com", emailVerified: true, name: "Ada" });
  });

  it("maps B2B org claims", async () => {
    const token = await signToken(key, { claims: { org_id: "org_1", org_role: "admin" } });
    expect(await checker().verify(token)).toMatchObject({ orgId: "org_1", orgRole: "admin" });
  });

  it("accepts a null or missing name", async () => {
    const c = checker();
    expect((await c.verify(await signToken(key, { claims: { name: null } }))).name).toBeNull();
    expect((await c.verify(await signToken(key, { omit: ["name"] }))).name).toBeNull();
  });

  it("accepts an aud array that contains the audience", async () => {
    const token = await signToken(key, { claims: { aud: ["other", AUDIENCE] } });
    expect((await checker().verify(token)).id).toBe("user_123");
  });

  it("returns raw claims with verifyWithClaims", async () => {
    const { claims } = await checker().verifyWithClaims(await signToken(key));
    expect(claims.iss).toBe(ISSUER);
  });

  it("verifies a token without kid when the JWKS has one key", async () => {
    expect((await checker().verify(await signToken(key, { kid: null }))).id).toBe("user_123");
  });

  it("accepts a token expired within clockTolerance", async () => {
    const token = await signToken(key, { expiresIn: -3 });
    expect((await checker({ clockTolerance: 10 }).verify(token)).id).toBe("user_123");
  });
});

describe("JWKS URL", () => {
  it("derives /api/auth/jwks from authUrl's origin", () => {
    const c = createTokenChecker({ authUrl: "https://auth.example.com/some/path", issuer: ISSUER, audience: AUDIENCE });
    expect(c.jwksUrl.href).toBe("https://auth.example.com/api/auth/jwks");
  });

  it("uses jwksUrl as given", async () => {
    const c = createTokenChecker({ jwksUrl: `${jwks.url}/api/auth/jwks`, issuer: ISSUER, audience: AUDIENCE });
    expect((await c.verify(await signToken(key))).id).toBe("user_123");
  });

  it("requires a URL, issuer and audience", () => {
    expect(() => createTokenChecker({ issuer: ISSUER, audience: AUDIENCE } as never)).toThrow(TypeError);
    expect(() => createTokenChecker({ authUrl: jwks.url, issuer: "", audience: AUDIENCE })).toThrow(TypeError);
    expect(() => createTokenChecker({ authUrl: jwks.url, issuer: ISSUER, audience: "" })).toThrow(TypeError);
  });

  it("uses a custom fetch", async () => {
    let calls = 0;
    const c = checker({
      fetch: (input, init) => {
        calls++;
        return fetch(input, init);
      },
    });
    await c.verify(await signToken(key));
    expect(calls).toBe(1);
  });
});

describe("rejected tokens", () => {
  it("expired", async () => {
    const error = await rejection(checker().verify(await signToken(key, { expiresIn: -60 })));
    expect(error).toBeInstanceOf(TokenExpiredError);
    expect(error).toMatchObject({ code: "token_expired", status: 401 });
  });

  it("signed by a different key under the same kid", async () => {
    const impostor = await makeKey("key-1");
    const error = await rejection(checker().verify(await signToken(impostor)));
    expect(error).toBeInstanceOf(BadSignatureError);
  });

  it("payload tampered after signing", async () => {
    const [h, , s] = (await signToken(key)).split(".");
    const forged = Buffer.from(JSON.stringify({ sub: "admin", email: "x", email_verified: true })).toString(
      "base64url",
    );
    const error = await rejection(checker().verify(`${h}.${forged}.${s}`));
    expect(error).toBeInstanceOf(BadSignatureError);
  });

  it("wrong issuer", async () => {
    const error = await rejection(checker().verify(await signToken(key, { issuer: "http://evil.test" })));
    expect(error).toBeInstanceOf(WrongIssuerError);
  });

  it("wrong audience", async () => {
    const error = await rejection(checker().verify(await signToken(key, { audience: "https://other.test" })));
    expect(error).toBeInstanceOf(WrongAudienceError);
  });

  it.each([
    ["garbage", "not-a-jwt"],
    ["three junk parts", "a.b.c"],
    ["unsigned (alg none)", `${b64({ alg: "none" })}.${b64({ sub: "x" })}.`],
    ["HS256", `${b64({ alg: "HS256", kid: "key-1" })}.${b64({ sub: "x" })}.c2ln`],
  ])("malformed: %s", async (_label, token) => {
    const error = await rejection(checker().verify(token));
    expect(error).toBeInstanceOf(MalformedTokenError);
    expect(error.code).toBe("token_malformed");
  });

  it("empty token", async () => {
    expect(await rejection(checker().verify(""))).toBeInstanceOf(MissingTokenError);
  });

  it.each([
    ["missing sub", { omit: ["sub"] }],
    ["missing exp", { omit: ["exp"] }],
    ["missing iat", { omit: ["iat"] }],
    ["missing email", { omit: ["email"] }],
    ["email_verified not boolean", { claims: { email_verified: "yes" } }],
    ["name a number", { claims: { name: 42 } }],
    ["org_id not a string", { claims: { org_id: 7 } }],
    ["org_role not a string", { claims: { org_role: false } }],
    ["nbf in the future", { claims: { nbf: Math.floor(Date.now() / 1000) + 600 } }],
  ])("invalid claims: %s", async (_label, options) => {
    const error = await rejection(checker().verify(await signToken(key, options)));
    expect(error).toBeInstanceOf(InvalidClaimsError);
  });
});

describe("JWKS cache and rotation", () => {
  it("fetches the JWKS once for many verifications", async () => {
    const c = checker();
    const token = await signToken(key);
    await Promise.all(Array.from({ length: 10 }, () => c.verify(token)));
    await c.verify(token);
    expect(jwks.requests).toBe(1);
  });

  it("refetches on an unknown kid and accepts a rotated-in key", async () => {
    const c = checker({ cooldownMs: 0 });
    await c.verify(await signToken(key));
    const next = await makeKey("key-2");
    jwks.keys = [key.jwk, next.jwk];
    expect((await c.verify(await signToken(next))).id).toBe("user_123");
    expect(jwks.requests).toBe(2);
    // The old key still works while the server keeps it in the set.
    await c.verify(await signToken(key));
    expect(jwks.requests).toBe(2);
  });

  it("rejects tokens of a key the server dropped, once the cache is refreshed", async () => {
    const c = checker({ cooldownMs: 0, cacheMaxAgeMs: 0 });
    await c.verify(await signToken(key));
    const next = await makeKey("key-2");
    jwks.keys = [next.jwk];
    const error = await rejection(c.verify(await signToken(key)));
    expect(error).toBeInstanceOf(UnknownKeyError);
    expect(error.code).toBe("unknown_key");
  });

  it("unknown kid is rejected after a refetch", async () => {
    const stranger = await makeKey("key-404");
    const error = await rejection(checker().verify(await signToken(stranger)));
    expect(error).toBeInstanceOf(UnknownKeyError);
  });

  it("a flood of unknown kids triggers at most one refetch per cooldown", async () => {
    const c = checker({ cooldownMs: 60_000 });
    await c.verify(await signToken(key));
    expect(jwks.requests).toBe(1);
    const strangers = await Promise.all(Array.from({ length: 25 }, (_, i) => makeKey(`bogus-${i}`)));
    const tokens = await Promise.all(strangers.map((k) => signToken(k)));
    const results = await Promise.allSettled(tokens.map((t) => c.verify(t)));
    expect(results.every((r) => r.status === "rejected" && r.reason instanceof UnknownKeyError)).toBe(true);
    expect(jwks.requests).toBe(1);
  });

  it("refreshKeys fetches now", async () => {
    const c = checker();
    await c.refreshKeys();
    await c.refreshKeys();
    expect(jwks.requests).toBe(2);
  });
});

describe("JWKS unreachable", () => {
  it.each([
    ["HTTP 500", 500],
    ["HTTP 404", 404],
    ["invalid JSON", "bad-json"],
    ["not a JWKS", "bad-shape"],
  ] as const)("%s → JwksUnreachableError (503)", async (_label, mode) => {
    jwks.mode = mode;
    const error = await rejection(checker().verify(await signToken(key)));
    expect(error).toBeInstanceOf(JwksUnreachableError);
    expect(error).toMatchObject({ code: "jwks_unreachable", status: 503 });
  });

  it("connection refused", async () => {
    const c = checker();
    await jwks.stop();
    expect(await rejection(c.verify(await signToken(key)))).toBeInstanceOf(JwksUnreachableError);
  });

  it("timeout", async () => {
    jwks.mode = "hang";
    const error = await rejection(checker({ timeoutMs: 100 }).verify(await signToken(key)));
    expect(error).toBeInstanceOf(JwksUnreachableError);
  });

  it("refreshKeys reports the failure", async () => {
    jwks.mode = 503;
    expect(await rejection(checker().refreshKeys())).toBeInstanceOf(JwksUnreachableError);
  });
});

describe("verifyRequest", () => {
  it("reads the bearer token from a Request", async () => {
    const token = await signToken(key);
    const req = new Request("http://api.test/", { headers: { authorization: `Bearer ${token}` } });
    expect((await checker().verifyRequest(req)).id).toBe("user_123");
  });

  it("missing header → MissingTokenError", async () => {
    const error = await rejection(checker().verifyRequest(new Request("http://api.test/")));
    expect(error).toBeInstanceOf(MissingTokenError);
    expect(error.status).toBe(401);
  });

  it("non-bearer header → MalformedTokenError", async () => {
    await expect(checker().verifyRequest("Basic dXNlcjpwYXNz")).rejects.toBeInstanceOf(MalformedTokenError);
  });
});

function b64(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}
