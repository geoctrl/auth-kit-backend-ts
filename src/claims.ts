import type { JWTPayload } from "jose";
import { InvalidClaimsError } from "./errors.js";

/** The signed-in user, read from a verified JWT. Field names follow the server contract, "JWT claims": https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md */
export interface AuthUser {
  /** Our user id (`sub`). Never a provider's id. */
  id: string;
  email: string;
  emailVerified: boolean;
  name: string | null;
  /** B2B apps only. */
  orgId?: string;
  /** B2B apps only. */
  orgRole?: string;
}

/** Raw claims as the auth service signs them. */
export interface AuthClaims extends JWTPayload {
  iss: string;
  aud: string | string[];
  sub: string;
  iat: number;
  exp: number;
  email: string;
  email_verified: boolean;
  name: string | null;
  org_id?: string;
  org_role?: string;
}

/** Checks the non-registered claims and maps them to an `AuthUser`. */
export function toAuthUser(payload: JWTPayload): AuthUser {
  const { sub, email, email_verified, name, org_id, org_role } = payload as Record<string, unknown>;
  if (typeof sub !== "string" || sub === "") throw invalid("sub", "a non-empty string");
  if (typeof email !== "string") throw invalid("email", "a string");
  if (typeof email_verified !== "boolean") throw invalid("email_verified", "a boolean");
  // A missing `name` reads as null: the contract allows null, and some signers drop null claims.
  if (name != null && typeof name !== "string") throw invalid("name", "a string or null");
  if (org_id !== undefined && typeof org_id !== "string") throw invalid("org_id", "a string");
  if (org_role !== undefined && typeof org_role !== "string") throw invalid("org_role", "a string");

  const user: AuthUser = { id: sub, email, emailVerified: email_verified, name: name ?? null };
  if (org_id !== undefined) user.orgId = org_id;
  if (org_role !== undefined) user.orgRole = org_role;
  return user;
}

function invalid(claim: string, expected: string): InvalidClaimsError {
  return new InvalidClaimsError(`Claim "${claim}" must be ${expected}`);
}
