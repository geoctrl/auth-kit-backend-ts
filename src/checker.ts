import {
  createRemoteJWKSet,
  customFetch,
  errors,
  type JWTPayload,
  type JWTVerifyGetKey,
  jwtVerify,
  type RemoteJWKSetOptions,
} from "jose";
import { type AuthorizationSource, extractBearerToken } from "./bearer.js";
import { type AuthUser, toAuthUser } from "./claims.js";
import {
  BadSignatureError,
  InvalidClaimsError,
  JwksUnreachableError,
  MalformedTokenError,
  MissingTokenError,
  TokenCheckError,
  TokenExpiredError,
  UnknownKeyError,
  WrongAudienceError,
  WrongIssuerError,
} from "./errors.js";

/** Better Auth's JWKS path under the default `/api/auth` base path. */
export const JWKS_PATH = "/api/auth/jwks";

/** The only algorithm the auth service signs with (https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md, "JWT claims"). */
export const ALGORITHM = "ES256";

interface CommonOptions {
  /** Expected `iss`: the auth service's `AUTH_URL` (or `JWT_ISSUER` if the server sets it). */
  issuer: string;
  /** Expected `aud`: the server's `JWT_AUDIENCE`, e.g. `https://api.example.com`. */
  audience: string;
  /** Clock skew allowed on `exp`/`nbf`/`iat`, in seconds. Default 5. */
  clockTolerance?: number;
  /**
   * Minimum time between JWKS refetches triggered by an unknown `kid`, in ms. A flood of tokens
   * with made-up key ids costs at most one fetch per window. Default 30 000.
   */
  cooldownMs?: number;
  /** How long fetched keys are trusted before the next verification refetches them, in ms. Default 600 000. */
  cacheMaxAgeMs?: number;
  /** Timeout for one JWKS fetch, in ms. Default 5 000. */
  timeoutMs?: number;
  /** Custom fetch, e.g. to route through a proxy. Defaults to the global `fetch`. */
  fetch?: typeof globalThis.fetch;
}

export type TokenCheckerOptions = CommonOptions &
  (
    | {
        /** Auth service origin, e.g. `https://auth.example.com`. The JWKS is read from `<authUrl>/api/auth/jwks`. */
        authUrl: string | URL;
        jwksUrl?: never;
      }
    | {
        /** Full JWKS URL, when the auth service isn't on the default base path. */
        jwksUrl: string | URL;
        authUrl?: never;
      }
  );

export interface TokenChecker {
  /** Verifies a raw JWT. Throws a `TokenCheckError` subclass on any failure. */
  verify(token: string): Promise<AuthUser>;
  /** Same as `verify`, but also returns the raw claims. */
  verifyWithClaims(token: string): Promise<{ user: AuthUser; claims: JWTPayload }>;
  /**
   * Reads the Bearer token from a `Request`, `Headers` or header value and verifies it.
   * Throws `MissingTokenError` when there is no Authorization header.
   */
  verifyRequest(source: AuthorizationSource): Promise<AuthUser>;
  /** Fetches the JWKS now, ignoring the cooldown. Useful at startup to fail fast. */
  refreshKeys(): Promise<void>;
  /** The JWKS URL in use. */
  readonly jwksUrl: URL;
}

/** Creates a checker that verifies auth-kit JWTs against the auth service's JWKS. */
export function createTokenChecker(options: TokenCheckerOptions): TokenChecker {
  const jwksUrl = resolveJwksUrl(options);
  if (!options.issuer) throw new TypeError("issuer is required");
  if (!options.audience) throw new TypeError("audience is required");

  const remoteOptions: RemoteJWKSetOptions = {
    cooldownDuration: options.cooldownMs ?? 30_000,
    cacheMaxAge: options.cacheMaxAgeMs ?? 600_000,
    timeoutDuration: options.timeoutMs ?? 5_000,
  };
  if (options.fetch) {
    const f = options.fetch;
    remoteOptions[customFetch] = (url, init) => f(url, init);
  }
  const remote = createRemoteJWKSet(jwksUrl, remoteOptions);

  // jose throws plain errors for network failures and bad JWKS documents; name them.
  const getKey: JWTVerifyGetKey = async (header, token) => {
    try {
      return await remote(header, token);
    } catch (error) {
      throw mapKeyError(error);
    }
  };

  async function verifyWithClaims(token: string) {
    if (typeof token !== "string" || token === "") throw new MissingTokenError();
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, getKey, {
        algorithms: [ALGORITHM],
        issuer: options.issuer,
        audience: options.audience,
        clockTolerance: options.clockTolerance ?? 5,
        requiredClaims: ["exp", "iat", "sub"],
      }));
    } catch (error) {
      throw mapVerifyError(error);
    }
    return { user: toAuthUser(payload), claims: payload };
  }

  return {
    jwksUrl,
    verifyWithClaims,
    async verify(token) {
      return (await verifyWithClaims(token)).user;
    },
    async verifyRequest(source) {
      const token = extractBearerToken(source);
      if (token === null) throw new MissingTokenError();
      return (await verifyWithClaims(token)).user;
    },
    async refreshKeys() {
      try {
        await remote.reload();
      } catch (error) {
        throw mapKeyError(error);
      }
    },
  };
}

function resolveJwksUrl(options: TokenCheckerOptions): URL {
  if (options.jwksUrl) return new URL(options.jwksUrl);
  if (options.authUrl) {
    const base = new URL(options.authUrl);
    return new URL(JWKS_PATH, base.origin);
  }
  throw new TypeError("authUrl or jwksUrl is required");
}

function mapKeyError(error: unknown): unknown {
  if (error instanceof TokenCheckError) return error;
  if (error instanceof errors.JWKSNoMatchingKey || error instanceof errors.JWKSMultipleMatchingKeys) {
    return new UnknownKeyError(undefined, error);
  }
  // Timeout, network failure, non-200, invalid JSON or JWKS shape.
  return new JwksUnreachableError(undefined, error);
}

function mapVerifyError(error: unknown): TokenCheckError {
  if (error instanceof TokenCheckError) return error;
  if (error instanceof errors.JWTExpired) return new TokenExpiredError(undefined, error);
  if (error instanceof errors.JWSSignatureVerificationFailed) return new BadSignatureError(undefined, error);
  if (error instanceof errors.JWTClaimValidationFailed) {
    if (error.claim === "iss") return new WrongIssuerError(undefined, error);
    if (error.claim === "aud") return new WrongAudienceError(undefined, error);
    return new InvalidClaimsError(`Claim "${error.claim}" ${error.reason}: ${error.message}`, error);
  }
  if (error instanceof errors.JOSEAlgNotAllowed) {
    return new MalformedTokenError(`Algorithm not allowed (expected ${ALGORITHM})`, error);
  }
  if (
    error instanceof errors.JWSInvalid ||
    error instanceof errors.JWTInvalid ||
    error instanceof errors.JOSENotSupported ||
    error instanceof errors.JWKInvalid
  ) {
    return new MalformedTokenError(error.message, error);
  }
  // Anything else (e.g. a non-JOSE error from a bad key) is treated as a bad signature, never as success.
  return new BadSignatureError("Token could not be verified", error);
}
