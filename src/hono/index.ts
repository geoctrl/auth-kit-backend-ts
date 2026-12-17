import type { Context, MiddlewareHandler } from "hono";
import { extractBearerToken } from "../bearer.js";
import type { TokenChecker } from "../checker.js";
import type { AuthUser } from "../claims.js";
import { TokenCheckError } from "../errors.js";

/** Hono env for routes behind `authMiddleware`: `c.get("authUser")` is an `AuthUser`. */
export type AuthEnv = { Variables: { authUser: AuthUser } };
/** Hono env for routes behind `optionalAuthMiddleware`: `c.get("authUser")` may be null. */
export type OptionalAuthEnv = { Variables: { authUser: AuthUser | null } };

export interface AuthMiddlewareOptions {
  /** `realm` in the `WWW-Authenticate` header. Omitted by default. */
  realm?: string;
  /**
   * Builds the error response. Default: JSON `{ code, message }` with the error's status (401 or 503),
   * plus `WWW-Authenticate` on 401s.
   */
  onError?: (c: Context, error: TokenCheckError) => Response | Promise<Response>;
}

/**
 * Requires a valid JWT. Sets `c.get("authUser")`; answers 401 (with `WWW-Authenticate`) when the token
 * is missing or invalid, and 503 when the auth service's keys can't be fetched.
 */
export function authMiddleware(checker: TokenChecker, options: AuthMiddlewareOptions = {}): MiddlewareHandler<AuthEnv> {
  return async (c, next) => {
    try {
      c.set("authUser", await checker.verifyRequest(c.req.raw));
    } catch (error) {
      if (error instanceof TokenCheckError) return respond(c, error, options);
      throw error;
    }
    await next();
  };
}

/**
 * Allows anonymous requests: with no Authorization header, `c.get("authUser")` is `null`.
 * A token that is present but invalid still gets a 401, so clients know to refresh it
 * instead of silently browsing signed out.
 */
export function optionalAuthMiddleware(
  checker: TokenChecker,
  options: AuthMiddlewareOptions = {},
): MiddlewareHandler<OptionalAuthEnv> {
  return async (c, next) => {
    try {
      const token = extractBearerToken(c.req.raw);
      c.set("authUser", token === null ? null : await checker.verify(token));
    } catch (error) {
      if (error instanceof TokenCheckError) return respond(c, error, options);
      throw error;
    }
    await next();
  };
}

function respond(c: Context, error: TokenCheckError, options: AuthMiddlewareOptions): Response | Promise<Response> {
  if (options.onError) return options.onError(c, error);
  if (error.status === 401) c.header("WWW-Authenticate", wwwAuthenticate(error, options.realm));
  return c.json({ code: error.code, message: error.message }, error.status);
}

/** RFC 6750 §3: no error code when no credentials were sent; `invalid_token` otherwise. */
export function wwwAuthenticate(error: TokenCheckError, realm?: string): string {
  const params: string[] = [];
  if (realm) params.push(`realm="${quote(realm)}"`);
  if (error.code !== "token_missing") {
    params.push(`error="${error.code === "token_malformed" ? "invalid_request" : "invalid_token"}"`);
    params.push(`error_description="${quote(error.message)}"`);
  }
  return params.length ? `Bearer ${params.join(", ")}` : "Bearer";
}

function quote(value: string): string {
  return value.replace(/[\\"]/g, "\\$&").replace(/[\r\n]/g, " ");
}
