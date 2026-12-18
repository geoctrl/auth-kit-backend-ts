import { describe, expect, it } from "vitest";
import {
  EMAIL_TYPES,
  HookPayloadError,
  HookVerificationError,
  parseHookPayload,
  type SendEmailPayload,
  signedHookHeaders,
  signHookPayload,
  verifyHook,
  verifyHookRequest,
  verifyHookSignature,
} from "../src/hooks/index.js";
import vectors from "./vectors/hook-signatures.json" with { type: "json" };

const SECRET = "test-secret";
const now = () => Math.floor(Date.now() / 1000);

async function signedRequest(body: string, options: { secret?: string; timestamp?: number } = {}) {
  const headers = await signedHookHeaders(options.secret ?? SECRET, body, {
    ...(options.timestamp === undefined ? {} : { timestamp: options.timestamp }),
    idempotencyKey: "idem-1",
  });
  return new Request("http://backend.test/auth-hooks/x", { method: "POST", headers, body });
}

describe("signature vectors", () => {
  it.each(vectors.cases)("$name: signHookPayload matches", async (c) => {
    expect(await signHookPayload(c.secret, c.timestamp, c.body)).toBe(c.signature);
  });

  it.each(vectors.cases)("$name: verifyHookSignature accepts", async (c) => {
    const ts = await verifyHookSignature(c.secret, c.body, String(c.timestamp), c.signature, { now: c.timestamp });
    expect(ts).toBe(c.timestamp);
  });

  it.each(vectors.cases)("$name: a changed body is rejected", async (c) => {
    await expect(
      verifyHookSignature(c.secret, `${c.body} `, String(c.timestamp), c.signature, { now: c.timestamp }),
    ).rejects.toMatchObject({ code: "signature_invalid" });
  });
});

describe("verifyHookSignature", () => {
  const body = '{"email":"a@b.com","provider":"apple"}';

  async function attempt(overrides: { ts?: string | null; sig?: string | null; secret?: string | string[] }) {
    const ts = now();
    const sig = await signHookPayload(SECRET, ts, body);
    return verifyHookSignature(
      overrides.secret ?? SECRET,
      body,
      overrides.ts === undefined ? String(ts) : overrides.ts,
      overrides.sig === undefined ? sig : overrides.sig,
    );
  }

  it("accepts a fresh, correct signature", async () => {
    expect(await attempt({})).toBeCloseTo(now(), -1);
  });

  it.each([
    ["missing signature", { sig: null }, "signature_missing"],
    ["missing timestamp", { ts: null }, "timestamp_invalid"],
    ["non-numeric timestamp", { ts: "yesterday" }, "timestamp_invalid"],
    ["timestamp too old", { ts: String(now() - 301) }, "timestamp_out_of_window"],
    ["timestamp too far ahead", { ts: String(now() + 301) }, "timestamp_out_of_window"],
    ["wrong secret", { secret: "other" }, "signature_invalid"],
    ["no v1 entry", { sig: "v0=abcd" }, "signature_invalid"],
    ["short hex", { sig: "v1=abcd" }, "signature_invalid"],
    ["non-hex", { sig: `v1=${"z".repeat(64)}` }, "signature_invalid"],
  ] as const)("%s → %s", async (_label, overrides, code) => {
    const error = await attempt(overrides).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(HookVerificationError);
    expect(error).toMatchObject({ code, status: 401 });
  });

  it("signature for another timestamp fails even within the window", async () => {
    const ts = now();
    const sig = await signHookPayload(SECRET, ts - 10, body);
    await expect(verifyHookSignature(SECRET, body, String(ts), sig)).rejects.toMatchObject({
      code: "signature_invalid",
    });
  });

  it("accepts the edge of the window and a custom tolerance", async () => {
    const ts = 1_000_000;
    const sig = await signHookPayload(SECRET, ts, body);
    await expect(verifyHookSignature(SECRET, body, String(ts), sig, { now: ts + 300 })).resolves.toBe(ts);
    await expect(
      verifyHookSignature(SECRET, body, String(ts), sig, { now: ts + 30, toleranceSeconds: 10 }),
    ).rejects.toMatchObject({ code: "timestamp_out_of_window" });
  });

  it("accepts any of several secrets (rotation)", async () => {
    expect(await attempt({ secret: ["new-secret", SECRET] })).toBeGreaterThan(0);
  });

  it("accepts a header listing several signatures", async () => {
    const ts = now();
    const good = await signHookPayload(SECRET, ts, body);
    const bad = await signHookPayload("other", ts, body);
    await expect(verifyHookSignature(SECRET, body, String(ts), `${bad}, ${good}`)).resolves.toBe(ts);
  });

  it("rejects an empty secret", async () => {
    await expect(attempt({ secret: "" })).rejects.toBeInstanceOf(TypeError);
    await expect(attempt({ secret: [] })).rejects.toBeInstanceOf(TypeError);
  });
});

describe("verifyHookRequest / verifyHook", () => {
  it("returns body, raw body, timestamp and idempotency key", async () => {
    const raw = JSON.stringify({ email: "a@b.com", provider: "google" });
    const hook = await verifyHookRequest(await signedRequest(raw), SECRET);
    expect(hook).toMatchObject({
      body: { email: "a@b.com", provider: "google" },
      rawBody: raw,
      idempotencyKey: "idem-1",
    });
    expect(hook.timestamp).toBeCloseTo(now(), -1);
  });

  it("rejects a bad signature before parsing", async () => {
    const req = await signedRequest("not json", { secret: "other" });
    await expect(verifyHookRequest(req, SECRET)).rejects.toBeInstanceOf(HookVerificationError);
  });

  it("rejects a signed body that isn't JSON with HookPayloadError", async () => {
    await expect(verifyHookRequest(await signedRequest("not json"), SECRET)).rejects.toBeInstanceOf(HookPayloadError);
  });

  it("rejects an expired request", async () => {
    const req = await signedRequest("{}", { timestamp: now() - 1000 });
    await expect(verifyHookRequest(req, SECRET)).rejects.toMatchObject({ code: "timestamp_out_of_window" });
  });

  it("verifyHook types and checks the payload", async () => {
    const raw = JSON.stringify({ type: "sign-in-code", to: "a@b.com", data: { code: "482913", expiresInMinutes: 10 } });
    const { body } = await verifyHook(await signedRequest(raw), SECRET, "send-email");
    expect(body.type === "sign-in-code" && body.data.code).toBe("482913");
  });

  it("verifyHook rejects a payload for the wrong hook", async () => {
    const raw = JSON.stringify({ email: "a@b.com", provider: "apple" });
    await expect(verifyHook(await signedRequest(raw), SECRET, "user-created")).rejects.toBeInstanceOf(HookPayloadError);
  });
});

describe("parseHookPayload", () => {
  const emails: Record<SendEmailPayload["type"], SendEmailPayload> = {
    "sign-in-code": { type: "sign-in-code", to: "a@b.com", data: { code: "1", expiresInMinutes: 10 } },
    "magic-link": { type: "magic-link", to: "a@b.com", data: { url: "https://x?token=t", expiresInMinutes: 10 } },
    "reset-password": {
      type: "reset-password",
      to: "a@b.com",
      data: { url: "https://x?token=t", expiresInMinutes: 30 },
    },
    "verify-email": { type: "verify-email", to: "a@b.com", data: { url: "https://x" } },
    "change-email": { type: "change-email", to: "a@b.com", data: { url: "https://x", newEmail: "c@d.com" } },
    "delete-account": { type: "delete-account", to: "a@b.com", data: { url: "https://x" } },
    "org-invite": { type: "org-invite", to: "a@b.com", data: { url: "https://x", orgName: "O", inviterName: "I" } },
  };

  it("covers every email type", () => {
    expect(Object.keys(emails).sort()).toEqual([...EMAIL_TYPES].sort());
  });

  it.each(Object.values(emails))("accepts send-email $type", (payload) => {
    expect(parseHookPayload("send-email", payload)).toEqual(payload);
  });

  it.each(Object.values(emails))("rejects send-email $type with empty data", (payload) => {
    expect(() => parseHookPayload("send-email", { ...payload, data: {} })).toThrow(HookPayloadError);
  });

  it("send-email narrows on type", () => {
    const p = parseHookPayload("send-email", emails["change-email"]);
    if (p.type !== "change-email") throw new Error("narrowing");
    expect(p.data.newEmail).toBe("c@d.com");
  });

  it.each([
    ["unknown type", { type: "newsletter", to: "a@b.com", data: {} }],
    ["prototype key as type", { type: "toString", to: "a@b.com", data: {} }],
    ["missing data", { type: "verify-email", to: "a@b.com" }],
    ["to not a string", { type: "verify-email", to: 1, data: { url: "x" } }],
    ["expiresInMinutes not a number", { type: "sign-in-code", to: "a", data: { code: "1", expiresInMinutes: "10" } }],
  ])("rejects send-email: %s", (_label, payload) => {
    expect(() => parseHookPayload("send-email", payload)).toThrow(HookPayloadError);
  });

  it("magic-link and reset-password narrow to url + expiresInMinutes", () => {
    const p = parseHookPayload("send-email", emails["reset-password"]);
    if (p.type !== "reset-password") throw new Error("narrowing");
    expect(p.data).toEqual({ url: "https://x?token=t", expiresInMinutes: 30 });
    expect(() =>
      parseHookPayload("send-email", { type: "magic-link", to: "a@b.com", data: { url: "https://x" } }),
    ).toThrow(HookPayloadError);
  });

  it.each(["email-password", "email-otp", "magic-link", "apple", "google", "some-future-provider"])(
    "can-sign-up accepts provider %s",
    (provider) => {
      expect(parseHookPayload("can-sign-up", { email: "a@b.com", provider }).provider).toBe(provider);
    },
  );

  it("can-sign-up", () => {
    expect(parseHookPayload("can-sign-up", { email: "a@b.com", provider: "apple" }).provider).toBe("apple");
    expect(() => parseHookPayload("can-sign-up", { email: "a@b.com" })).toThrow(HookPayloadError);
  });

  it("user-created", () => {
    const ok = { id: "u", email: "a@b.com", name: null, emailVerified: false, createdAt: "2026-12-17T00:00:00Z" };
    expect(parseHookPayload("user-created", ok)).toEqual(ok);
    expect(() => parseHookPayload("user-created", { ...ok, emailVerified: "no" })).toThrow(HookPayloadError);
    expect(() => parseHookPayload("user-created", { ...ok, name: undefined })).toThrow(HookPayloadError);
  });

  it.each([null, [], "x", 3])("rejects a non-object body (%j)", (body) => {
    expect(() => parseHookPayload("can-sign-up", body)).toThrow(HookPayloadError);
  });

  it("rejects an unknown hook", () => {
    expect(() => parseHookPayload("nope" as never, {})).toThrow(HookPayloadError);
  });
});
