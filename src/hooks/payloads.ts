/** Payloads of the auth service's hook calls. See "Hooks" in https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md */

/** Sign-in methods the server names in `can-sign-up`. Open-ended: later servers may add more. */
export type SignUpProvider =
  | "email-password"
  | "email-otp"
  | "magic-link"
  | "apple"
  | "google"
  // Keeps autocomplete for the known values while accepting new ones.
  | (string & {});

export interface CanSignUpPayload {
  email: string;
  /** `email-password` and `magic-link` since server 0.1.4. */
  provider: SignUpProvider;
}

export type CanSignUpResponse = { allow: true } | { allow: false; message: string };

export interface UserCreatedPayload {
  id: string;
  email: string;
  name: string | null;
  emailVerified: boolean;
  /** ISO 8601. */
  createdAt: string;
}

export interface SignInCodeEmail {
  type: "sign-in-code";
  to: string;
  data: { code: string; expiresInMinutes: number };
}
/** Since server 0.1.4. `url` signs the user in: single use, valid for `expiresInMinutes` (10). */
export interface MagicLinkEmail {
  type: "magic-link";
  to: string;
  data: { url: string; expiresInMinutes: number };
}
/** Since server 0.1.4. `url` lets the user set a new password: single use, valid for `expiresInMinutes` (30). */
export interface ResetPasswordEmail {
  type: "reset-password";
  to: string;
  data: { url: string; expiresInMinutes: number };
}
export interface VerifyEmailEmail {
  type: "verify-email";
  to: string;
  data: { url: string };
}
export interface ChangeEmailEmail {
  type: "change-email";
  to: string;
  data: { url: string; newEmail: string };
}
export interface DeleteAccountEmail {
  type: "delete-account";
  to: string;
  data: { url: string };
}
export interface OrgInviteEmail {
  type: "org-invite";
  to: string;
  data: { url: string; orgName: string; inviterName: string };
}

/** `send-email` body: switch on `type` to get the matching `data`. */
export type SendEmailPayload =
  | SignInCodeEmail
  | MagicLinkEmail
  | ResetPasswordEmail
  | VerifyEmailEmail
  | ChangeEmailEmail
  | DeleteAccountEmail
  | OrgInviteEmail;

export type EmailType = SendEmailPayload["type"];

export interface HookPayloads {
  "can-sign-up": CanSignUpPayload;
  "user-created": UserCreatedPayload;
  "send-email": SendEmailPayload;
}

export type HookName = keyof HookPayloads;

export const HOOK_NAMES: readonly HookName[] = ["can-sign-up", "user-created", "send-email"];

/** The body didn't match the contract for that hook. Answer 400. */
export class HookPayloadError extends Error {
  readonly status = 400;
  constructor(message: string) {
    super(message);
    this.name = "HookPayloadError";
  }
}

type Shape = Record<string, "string" | "number" | "boolean" | "string|null">;

const EMAIL_DATA: Record<EmailType, Shape> = {
  "sign-in-code": { code: "string", expiresInMinutes: "number" },
  "magic-link": { url: "string", expiresInMinutes: "number" },
  "reset-password": { url: "string", expiresInMinutes: "number" },
  "verify-email": { url: "string" },
  "change-email": { url: "string", newEmail: "string" },
  "delete-account": { url: "string" },
  "org-invite": { url: "string", orgName: "string", inviterName: "string" },
};

export const EMAIL_TYPES = Object.keys(EMAIL_DATA) as EmailType[];

/** Checks `body` against the contract for `hook` and returns it typed. Extra fields are allowed. */
export function parseHookPayload<H extends HookName>(hook: H, body: unknown): HookPayloads[H] {
  const obj = asObject(body, "body");
  switch (hook) {
    case "can-sign-up":
      check(obj, { email: "string", provider: "string" }, "body");
      break;
    case "user-created":
      check(
        obj,
        { id: "string", email: "string", name: "string|null", emailVerified: "boolean", createdAt: "string" },
        "body",
      );
      break;
    case "send-email": {
      check(obj, { type: "string", to: "string" }, "body");
      const shape = EMAIL_DATA[obj.type as EmailType];
      if (!Object.hasOwn(EMAIL_DATA, obj.type as string) || !shape) {
        throw new HookPayloadError(`Unknown email type "${String(obj.type)}"`);
      }
      check(asObject(obj.data, "data"), shape, "data");
      break;
    }
    default:
      throw new HookPayloadError(`Unknown hook "${String(hook)}"`);
  }
  return obj as unknown as HookPayloads[H];
}

function asObject(value: unknown, where: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HookPayloadError(`${where} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function check(obj: Record<string, unknown>, shape: Shape, where: string): void {
  for (const [key, type] of Object.entries(shape)) {
    const value = obj[key];
    const ok =
      type === "string|null"
        ? value === null || typeof value === "string"
        : type === "number"
          ? typeof value === "number" && Number.isFinite(value)
          : typeof value === type;
    if (!ok)
      throw new HookPayloadError(
        `${where}.${key} must be ${type === "string|null" ? "a string or null" : `a ${type}`}`,
      );
  }
}
