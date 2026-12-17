import { type HookName, HookPayloadError, type HookPayloads, parseHookPayload } from "./payloads.js";
import {
  IDEMPOTENCY_HEADER,
  SIGNATURE_HEADER,
  TIMESTAMP_HEADER,
  type VerifySignatureOptions,
  verifyHookSignature,
} from "./signature.js";

export * from "./payloads.js";
export * from "./signature.js";

/** A hook call whose signature checked out. */
export interface VerifiedHook<T = unknown> {
  /** Parsed JSON body. */
  body: T;
  /** The body exactly as signed. */
  rawBody: string;
  /** `X-Auth-Kit-Timestamp`, unix seconds. */
  timestamp: number;
  /** `Idempotency-Key`: the same on the service's retry. Dedupe side effects (emails!) on it. */
  idempotencyKey: string | null;
}

/**
 * Verifies a hook request from the auth service: signature, then timestamp window, then JSON.
 * Reads (consumes) the request body. Throws `HookVerificationError` (401) or `HookPayloadError` (400).
 */
export async function verifyHookRequest(
  request: Request,
  secret: string | readonly string[],
  options?: VerifySignatureOptions,
): Promise<VerifiedHook> {
  const rawBody = await request.text();
  const timestamp = await verifyHookSignature(
    secret,
    rawBody,
    request.headers.get(TIMESTAMP_HEADER),
    request.headers.get(SIGNATURE_HEADER),
    options,
  );
  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    throw new HookPayloadError("body is not valid JSON");
  }
  return { body, rawBody, timestamp, idempotencyKey: request.headers.get(IDEMPOTENCY_HEADER) };
}

/** `verifyHookRequest` plus a check that the body matches the named hook's contract. */
export async function verifyHook<H extends HookName>(
  request: Request,
  secret: string | readonly string[],
  hook: H,
  options?: VerifySignatureOptions,
): Promise<VerifiedHook<HookPayloads[H]>> {
  const verified = await verifyHookRequest(request, secret, options);
  return { ...verified, body: parseHookPayload(hook, verified.body) };
}
