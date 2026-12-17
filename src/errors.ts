/** Why a token was rejected. Stable: safe to switch on and to log. */
export type TokenErrorCode =
  | "token_missing"
  | "token_malformed"
  | "token_expired"
  | "bad_signature"
  | "unknown_key"
  | "wrong_issuer"
  | "wrong_audience"
  | "invalid_claims"
  | "jwks_unreachable";

/** Base class of every error `createTokenChecker` throws. */
export class TokenCheckError extends Error {
  readonly code: TokenErrorCode;
  /**
   * HTTP status a backend should answer with: 401 for a bad or missing token,
   * 503 when the keys could not be fetched (the token may be fine).
   */
  readonly status: 401 | 503;

  constructor(code: TokenErrorCode, message: string, options?: { cause?: unknown; status?: 401 | 503 }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = new.target.name;
    this.code = code;
    this.status = options?.status ?? 401;
  }
}

/** No token was presented. */
export class MissingTokenError extends TokenCheckError {
  constructor(message = "No bearer token") {
    super("token_missing", message);
  }
}

/** Not a JWT, not a Bearer header, or a header/alg we don't accept. */
export class MalformedTokenError extends TokenCheckError {
  constructor(message = "Malformed token", cause?: unknown) {
    super("token_malformed", message, { cause });
  }
}

/** `exp` has passed (beyond the clock tolerance). Clients should mint a new JWT and retry once. */
export class TokenExpiredError extends TokenCheckError {
  constructor(message = "Token expired", cause?: unknown) {
    super("token_expired", message, { cause });
  }
}

/** The signature does not match the key named by `kid`. */
export class BadSignatureError extends TokenCheckError {
  constructor(message = "Bad token signature", cause?: unknown) {
    super("bad_signature", message, { cause });
  }
}

/** The token's `kid` is not in the auth service's JWKS, even after a refetch. */
export class UnknownKeyError extends TokenCheckError {
  constructor(message = "Token signed by an unknown key", cause?: unknown) {
    super("unknown_key", message, { cause });
  }
}

export class WrongIssuerError extends TokenCheckError {
  constructor(message = "Wrong token issuer", cause?: unknown) {
    super("wrong_issuer", message, { cause });
  }
}

export class WrongAudienceError extends TokenCheckError {
  constructor(message = "Wrong token audience", cause?: unknown) {
    super("wrong_audience", message, { cause });
  }
}

/** Signature is valid but the claims don't match the contract (missing `sub`, wrong types, `nbf` in the future…). */
export class InvalidClaimsError extends TokenCheckError {
  constructor(message = "Invalid token claims", cause?: unknown) {
    super("invalid_claims", message, { cause });
  }
}

/** The JWKS could not be fetched or parsed. Answer 503, not 401: the client did nothing wrong. */
export class JwksUnreachableError extends TokenCheckError {
  constructor(message = "Could not fetch the auth service's keys", cause?: unknown) {
    super("jwks_unreachable", message, { cause, status: 503 });
  }
}
