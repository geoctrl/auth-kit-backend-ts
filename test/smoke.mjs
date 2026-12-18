// Runs the built package (dist/) through its public exports on whatever runtime runs this file:
//   node test/smoke.mjs   |   bun test/smoke.mjs
// Run `bun run build` first.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createTokenChecker, SUPPORTED_SERVER, TokenExpiredError } from "@geoctrl/auth-kit-backend-ts";
import { authMiddleware } from "@geoctrl/auth-kit-backend-ts/hono";
import { signedHookHeaders, verifyHook } from "@geoctrl/auth-kit-backend-ts/hooks";
import { Hono } from "hono";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const runtime = typeof Bun === "undefined" ? `node ${process.version}` : `bun ${Bun.version}`;

const { privateKey, publicKey } = await generateKeyPair("ES256");
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256" };
const server = createServer((_req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ keys: [jwk] }));
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const authUrl = `http://127.0.0.1:${server.address().port}`;

try {
  const sign = (exp) =>
    new SignJWT({ sub: "u1", email: "a@b.com", email_verified: true, name: null })
      .setProtectedHeader({ alg: "ES256", kid: "k1" })
      .setIssuer(authUrl)
      .setAudience("api")
      .setIssuedAt()
      .setExpirationTime(exp)
      .sign(privateKey);

  const checker = createTokenChecker({ authUrl, issuer: authUrl, audience: "api" });
  assert.equal((await checker.verify(await sign("15m"))).id, "u1");
  await assert.rejects(checker.verify(await sign(Math.floor(Date.now() / 1000) - 60)), TokenExpiredError);

  const app = new Hono().get("/me", authMiddleware(checker), (c) => c.text(c.get("authUser").email));
  const ok = await app.request("/me", { headers: { authorization: `Bearer ${await sign("15m")}` } });
  assert.equal(await ok.text(), "a@b.com");
  assert.equal((await app.request("/me")).status, 401);

  const body = JSON.stringify({ email: "a@b.com", provider: "apple" });
  const req = new Request("http://x/can-sign-up", {
    method: "POST",
    headers: await signedHookHeaders("s", body),
    body,
  });
  assert.equal((await verifyHook(req, "s", "can-sign-up")).body.provider, "apple");

  assert.equal(SUPPORTED_SERVER, ">=0.1.0 <0.2.0");
  console.log(`smoke ok on ${runtime}`);
} finally {
  server.close();
}
