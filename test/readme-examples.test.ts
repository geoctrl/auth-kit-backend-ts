// The README's examples, compiled by `bun run typecheck` and exercised once so they don't rot.
import { Hono } from "hono";
import { expect, it } from "vitest";
import { type AuthEnv, authMiddleware, optionalAuthMiddleware } from "../src/hono/index.js";
import {
  HookPayloadError,
  HookVerificationError,
  parseHookPayload,
  signedHookHeaders,
  verifyHook,
  verifyHookSignature,
} from "../src/hooks/index.js";
import { type AuthUser, createTokenChecker } from "../src/index.js";

const checker = createTokenChecker({ authUrl: "http://127.0.0.1:9", issuer: "i", audience: "a" });
const isAdmin = async (id: string) => id === "admin";
const loadAuthUser = async (id: string): Promise<AuthUser | null> => ({
  id,
  email: "",
  emailVerified: true,
  name: null,
});
const audit = async (_e: string, _d: unknown) => {};
const sent: string[] = [];

const app = new Hono()
  .get("/me", authMiddleware(checker), (c) => c.json(c.get("authUser")))
  .get("/recipes", optionalAuthMiddleware(checker), (c) => {
    const user = c.get("authUser");
    return c.json({ signedIn: user !== null });
  });

const api = new Hono<AuthEnv>().use(authMiddleware(checker));
api.use(async (c, next) => {
  const actAs = c.req.header("X-Act-As");
  if (actAs) {
    const admin = c.get("authUser");
    if (!(await isAdmin(admin.id))) return c.json({ code: "forbidden" }, 403);
    const target = await loadAuthUser(actAs);
    if (!target) return c.json({ code: "not_found" }, 404);
    await audit("act-as", { admin: admin.id, target: target.id });
    c.set("authUser", target);
  }
  await next();
});

const secret = "s";
const hooks = new Hono()
  .post("/can-sign-up", async (c) => {
    const { body } = await verifyHook(c.req.raw, secret, "can-sign-up");
    const allowed = body.email.endsWith("@ok.test");
    return c.json(allowed ? { allow: true } : { allow: false, message: "We're invite-only for now." });
  })
  .post("/send-email", async (c) => {
    const { body } = await verifyHook(c.req.raw, secret, "send-email");
    switch (body.type) {
      case "sign-in-code":
        sent.push(`${body.to}:${body.data.code}:${body.data.expiresInMinutes}`);
        break;
      case "change-email":
        sent.push(body.data.newEmail);
        break;
      default:
        sent.push(body.data.url);
    }
    return c.body(null, 204);
  })
  .onError((error, c) => {
    if (error instanceof HookVerificationError || error instanceof HookPayloadError) {
      return c.json({ code: error.name }, error.status);
    }
    throw error;
  });

it("hook routes from the README work", async () => {
  const raw = JSON.stringify({ type: "sign-in-code", to: "a@b.com", data: { code: "1", expiresInMinutes: 10 } });
  const ok = await hooks.request("/send-email", {
    method: "POST",
    headers: await signedHookHeaders(secret, raw),
    body: raw,
  });
  expect(ok.status).toBe(204);
  expect(sent).toEqual(["a@b.com:1:10"]);

  const deny = JSON.stringify({ email: "x@no.test", provider: "apple" });
  const res = await hooks.request("/can-sign-up", {
    method: "POST",
    headers: await signedHookHeaders(secret, deny),
    body: deny,
  });
  expect(await res.json()).toEqual({ allow: false, message: "We're invite-only for now." });

  const bad = await hooks.request("/can-sign-up", {
    method: "POST",
    headers: await signedHookHeaders("wrong", deny),
    body: deny,
  });
  expect(bad.status).toBe(401);
});

it("Hono routes from the README answer 401 without a token", async () => {
  expect((await app.request("/me")).status).toBe(401);
  expect((await api.request("/anything")).status).toBe(401);
});

it("the README's framework-neutral hook path works on a raw body string", async () => {
  const raw = JSON.stringify({
    type: "magic-link",
    to: "a@b.com",
    data: { url: "https://x?token=t", expiresInMinutes: 10 },
  });
  const headers = await signedHookHeaders(secret, raw);
  await verifyHookSignature(secret, raw, headers["X-Auth-Kit-Timestamp"], headers["X-Auth-Kit-Signature"]);
  const email = parseHookPayload("send-email", JSON.parse(raw));
  expect(email.type === "magic-link" && email.data.expiresInMinutes).toBe(10);
});

it("verifyRequest takes the header value as a string (Express style)", async () => {
  await expect(checker.verifyRequest(undefined)).rejects.toMatchObject({ code: "token_missing" });
});
