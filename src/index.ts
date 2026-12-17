export { type AuthorizationSource, extractBearerToken } from "./bearer.js";
export {
  ALGORITHM,
  createTokenChecker,
  JWKS_PATH,
  type TokenChecker,
  type TokenCheckerOptions,
} from "./checker.js";
export { type AuthClaims, type AuthUser, toAuthUser } from "./claims.js";
export {
  BadSignatureError,
  InvalidClaimsError,
  JwksUnreachableError,
  MalformedTokenError,
  MissingTokenError,
  TokenCheckError,
  type TokenErrorCode,
  TokenExpiredError,
  UnknownKeyError,
  WrongAudienceError,
  WrongIssuerError,
} from "./errors.js";

/** Server versions this release is tested against. */
export const SUPPORTED_SERVER = ">=0.1.0 <0.2.0";
