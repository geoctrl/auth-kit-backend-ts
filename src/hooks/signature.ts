export const SIGNATURE_HEADER = "X-Auth-Kit-Signature";
export const TIMESTAMP_HEADER = "X-Auth-Kit-Timestamp";
export const IDEMPOTENCY_HEADER = "Idempotency-Key";
/** Largest allowed gap between the hook's timestamp and our clock, in seconds. */
export const DEFAULT_TOLERANCE_SECONDS = 300;

export type HookErrorCode = "signature_missing" | "signature_invalid" | "timestamp_invalid" | "timestamp_out_of_window";

/** The hook call wasn't signed by the auth service. Answer 401 and do nothing. */
export class HookVerificationError extends Error {
  readonly status = 401;
  readonly code: HookErrorCode;
  constructor(code: HookErrorCode, message: string) {
    super(message);
    this.name = "HookVerificationError";
    this.code = code;
  }
}

const encoder = new TextEncoder();

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
    "verify",
  ]);
}

function signedContent(timestamp: number | string, rawBody: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(`${timestamp}.${rawBody}`);
}

/**
 * Computes the `X-Auth-Kit-Signature` value (`v1=<hex>`) for a body.
 * The auth service does this; backends use it in tests and fakes.
 */
export async function signHookPayload(secret: string, timestamp: number | string, rawBody: string): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", await hmacKey(secret), signedContent(timestamp, rawBody));
  return `v1=${toHex(new Uint8Array(mac))}`;
}

/** Headers for a signed hook call, for tests and fakes. */
export async function signedHookHeaders(
  secret: string,
  rawBody: string,
  options: { timestamp?: number; idempotencyKey?: string } = {},
): Promise<Record<string, string>> {
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);
  return {
    "content-type": "application/json",
    [TIMESTAMP_HEADER]: String(timestamp),
    [SIGNATURE_HEADER]: await signHookPayload(secret, timestamp, rawBody),
    [IDEMPOTENCY_HEADER]: options.idempotencyKey ?? crypto.randomUUID(),
  };
}

export interface VerifySignatureOptions {
  /** Allowed clock gap in seconds. Default 300. */
  toleranceSeconds?: number;
  /** Current time in unix seconds. For tests. */
  now?: number;
}

/**
 * Checks a hook signature against the raw body. Accepts several secrets so a backend can roll
 * `AUTH_HOOKS_SECRET` without downtime. Comparison is constant-time (`crypto.subtle.verify`).
 * Returns the parsed timestamp.
 */
export async function verifyHookSignature(
  secret: string | readonly string[],
  rawBody: string,
  timestampHeader: string | null | undefined,
  signatureHeader: string | null | undefined,
  options: VerifySignatureOptions = {},
): Promise<number> {
  const secrets = typeof secret === "string" ? [secret] : secret;
  if (secrets.length === 0 || secrets.some((s) => !s)) throw new TypeError("hook secret must be a non-empty string");
  if (!signatureHeader) throw new HookVerificationError("signature_missing", `Missing ${SIGNATURE_HEADER}`);
  if (!timestampHeader) throw new HookVerificationError("timestamp_invalid", `Missing ${TIMESTAMP_HEADER}`);
  if (!/^\d{1,12}$/.test(timestampHeader.trim())) {
    throw new HookVerificationError("timestamp_invalid", `${TIMESTAMP_HEADER} must be unix seconds`);
  }
  const timestamp = Number(timestampHeader.trim());
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const tolerance = options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  if (Math.abs(now - timestamp) > tolerance) {
    throw new HookVerificationError("timestamp_out_of_window", `${TIMESTAMP_HEADER} is more than ${tolerance}s off`);
  }

  const candidates = signatureHeader
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.startsWith("v1="))
    .map((part) => fromHex(part.slice(3)))
    .filter((bytes): bytes is Uint8Array<ArrayBuffer> => bytes !== null);
  if (candidates.length === 0) throw new HookVerificationError("signature_invalid", "No v1 signature");

  // Signed content is the header value as sent, so "0123" and "123" don't collide.
  const content = signedContent(timestampHeader.trim(), rawBody);
  for (const s of secrets) {
    const key = await hmacKey(s);
    for (const sig of candidates) {
      if (await crypto.subtle.verify("HMAC", key, sig, content)) return timestamp;
    }
  }
  throw new HookVerificationError("signature_invalid", "Signature does not match");
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length !== 64 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
