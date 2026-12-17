import { MalformedTokenError } from "./errors.js";

/** Anything a bearer token can be read from. */
export type AuthorizationSource = Request | Headers | string | null | undefined;

const BEARER = /^Bearer[ \t]+([A-Za-z0-9\-._~+/]+=*)[ \t]*$/i;

/**
 * Reads the token from an `Authorization: Bearer <token>` header.
 *
 * Returns `null` when there is no Authorization header at all.
 * Throws `MalformedTokenError` when there is one but it isn't a well-formed Bearer header
 * (e.g. `Basic …`), so a broken client is told so instead of being treated as anonymous.
 */
export function extractBearerToken(source: AuthorizationSource): string | null {
  const header = typeof source === "string" || source == null ? source : headersOf(source).get("authorization");
  if (header == null || header.trim() === "") return null;
  const match = BEARER.exec(header);
  if (!match?.[1]) throw new MalformedTokenError("Authorization header is not a Bearer token");
  return match[1];
}

function headersOf(source: Request | Headers): Headers {
  return source instanceof Headers ? source : source.headers;
}
