# @auth-kit/token-check

Checks auth-kit JWTs and hook calls in a TypeScript backend. Runs on Bun and Node 22+. Its only runtime dependency is [`jose`](https://github.com/panva/jose).

- **Token checking:** fetches and caches the auth service's JWKS, verifies ES256 signatures, `exp`, `iss` and `aud`, and returns a typed `AuthUser`.
- **Hono middleware** (`@auth-kit/token-check/hono`): handlers read `c.get("authUser")`.
- **Hook helpers** (`@auth-kit/token-check/hooks`): verify the signed calls the auth service sends to your backend (`can-sign-up`, `user-created`, `send-email`) and get typed payloads.

> The package name is a placeholder until the GitHub owner is chosen.

## Supported server versions

| token-check | auth-kit server                                           |
| ----------- | --------------------------------------------------------- |
| 0.1.x       | `>=0.1.0 <0.2.0` (tested against `auth-kit-server:0.1.4`) |

The range is also exported as `SUPPORTED_SERVER` and recorded in `package.json` under `authKit.supportedServer`.

## Install

```sh
bun add @auth-kit/token-check          # or npm install
bun add hono                            # only if you use the Hono middleware (v4.6+ or v5)
```

While working on an app and this package together, link the local checkout with `bun link` in this repo, then `bun link @auth-kit/token-check` in the app.

## Configure

| Option           | Required         |                                                                                                         |
| ---------------- | ---------------- | ------------------------------------------------------------------------------------------------------- |
| `authUrl`        | one of these two | Auth service origin, e.g. `https://auth.fullplate.app`. The JWKS is read from `<origin>/api/auth/jwks`. |
| `jwksUrl`        |                  | Full JWKS URL, if the server isn't on the default base path.                                            |
| `issuer`         | yes              | The server's `JWT_ISSUER`, which defaults to its `BETTER_AUTH_URL`.                                     |
| `audience`       | yes              | The server's `JWT_AUDIENCE`, e.g. `https://api.fullplate.app`.                                          |
| `clockTolerance` |                  | Allowed clock skew in seconds. Default `5`.                                                             |
| `cooldownMs`     |                  | Minimum gap between refetches caused by an unknown `kid`. Default `30000`.                              |
| `cacheMaxAgeMs`  |                  | How long fetched keys are used before the next refetch. Default `600000` (10 min).                      |
| `timeoutMs`      |                  | JWKS fetch timeout. Default `5000`.                                                                     |
| `fetch`          |                  | A custom `fetch`.                                                                                       |

The library reads no environment variables; the app passes them in. A typical setup:

```sh
AUTH_URL=https://auth.fullplate.app
JWT_AUDIENCE=https://api.fullplate.app
AUTH_HOOKS_SECRET=...        # same value as the server's AUTH_HOOKS_SECRET
```

## Use

### Verify a token

```ts
import { createTokenChecker, TokenCheckError } from "@auth-kit/token-check";

const checker = createTokenChecker({
  authUrl: process.env.AUTH_URL!,
  issuer: process.env.AUTH_URL!,
  audience: process.env.JWT_AUDIENCE!,
});

await checker.refreshKeys(); // optional: fail at startup if the auth service is unreachable

try {
  const user = await checker.verifyRequest(request); // or checker.verify(rawJwt)
  // user: { id, email, emailVerified, name, orgId?, orgRole? }
} catch (error) {
  if (error instanceof TokenCheckError) {
    return Response.json({ code: error.code }, { status: error.status });
  }
  throw error;
}
```

**Keys:** the JWKS is fetched on first use and cached for `cacheMaxAgeMs`. A token with an unknown `kid` (say, after the server rotates keys) triggers one refetch. Unknown kids cause at most one fetch per `cooldownMs`, so a flood of junk tokens can't hammer the auth service.

**Errors.** Every failure is a `TokenCheckError` subclass with a stable `code` and the HTTP `status` to answer with:

| Class                  | `code`             | `status` | When                                                                                          |
| ---------------------- | ------------------ | -------- | --------------------------------------------------------------------------------------------- |
| `MissingTokenError`    | `token_missing`    | 401      | No `Authorization` header, or an empty token                                                  |
| `MalformedTokenError`  | `token_malformed`  | 401      | Not a JWT, not `Bearer …`, or not ES256                                                       |
| `TokenExpiredError`    | `token_expired`    | 401      | `exp` has passed. The client mints a new JWT and retries once.                                |
| `BadSignatureError`    | `bad_signature`    | 401      | Signature doesn't match                                                                       |
| `UnknownKeyError`      | `unknown_key`      | 401      | `kid` not in the JWKS, even after a refetch                                                   |
| `WrongIssuerError`     | `wrong_issuer`     | 401      | `iss` mismatch                                                                                |
| `WrongAudienceError`   | `wrong_audience`   | 401      | `aud` mismatch                                                                                |
| `InvalidClaimsError`   | `invalid_claims`   | 401      | Missing `sub`/`iat`/`exp`, claims of the wrong type, `nbf` in the future                      |
| `JwksUnreachableError` | `jwks_unreachable` | **503**  | Keys couldn't be fetched (network, timeout, non-200, bad JSON). The token itself may be fine. |

`extractBearerToken(requestOrHeadersOrString)` is exported on its own too. It returns `null` when there's no header and throws `MalformedTokenError` for a header that isn't `Bearer <token>`.

### Hono

```ts
import { Hono } from "hono";
import { type AuthEnv, authMiddleware, optionalAuthMiddleware } from "@auth-kit/token-check/hono";

const app = new Hono()
  .get("/me", authMiddleware(checker), (c) => c.json(c.get("authUser")))
  .get("/recipes", optionalAuthMiddleware(checker), (c) => {
    const user = c.get("authUser"); // AuthUser | null
    return c.json({ signedIn: user !== null });
  });

// Or for a whole group:
const api = new Hono<AuthEnv>().use(authMiddleware(checker));
```

- `authMiddleware` answers **401** with JSON `{ code, message }` and an RFC 6750 `WWW-Authenticate` header (`Bearer` alone when no token was sent, `error="invalid_token"` otherwise). It answers **503** when the JWKS is unreachable.
- `optionalAuthMiddleware` lets requests with no `Authorization` header through, with `authUser = null`. A token that is present but invalid still gets a 401, so the client knows to refresh instead of quietly acting signed out.
- Options: `realm` for the challenge, and `onError(c, error)` to shape the response yourself.
- Types: `AuthEnv` / `OptionalAuthEnv` for `new Hono<AuthEnv>()`.

The first time the backend sees a user id, create its `users` row if it's missing. The `user-created` hook is best effort, so it can be lost.

### Admin "act as" (`X-Act-As`)

Acting as another user stays in the backend. The token always identifies the real caller. Check that caller's rights, then swap in the target user:

```ts
api.use(async (c, next) => {
  const actAs = c.req.header("X-Act-As");
  if (actAs) {
    const admin = c.get("authUser");
    if (!(await isAdmin(admin.id))) return c.json({ code: "forbidden" }, 403);
    const target = await loadAuthUser(actAs); // from your own users table
    if (!target) return c.json({ code: "not_found" }, 404);
    await audit("act-as", { admin: admin.id, target: target.id });
    c.set("authUser", target);
  }
  await next();
});
```

How you decide who is an admin is up to the app (a column in its own table, or `orgRole` in B2B apps). Nothing about it is in the token contract.

### Hooks (auth service → your backend)

The auth service calls `POST <AUTH_HOOKS_URL>/<hook>` with `X-Auth-Kit-Timestamp`, `X-Auth-Kit-Signature: v1=<hex HMAC-SHA256(secret, "<ts>.<raw body>")>` and `Idempotency-Key`. `verifyHook` checks the signature (constant time), the 300 s timestamp window and the body shape:

```ts
import { HookPayloadError, HookVerificationError, verifyHook } from "@auth-kit/token-check/hooks";

const secret = process.env.AUTH_HOOKS_SECRET!; // or [newSecret, oldSecret] while rotating

const hooks = new Hono()
  .post("/can-sign-up", async (c) => {
    const { body } = await verifyHook(c.req.raw, secret, "can-sign-up");
    const allowed = await isOnBetaList(body.email);
    return c.json(allowed ? { allow: true } : { allow: false, message: "We're invite-only for now." });
  })
  .post("/user-created", async (c) => {
    const { body } = await verifyHook(c.req.raw, secret, "user-created");
    await upsertUser({ id: body.id, email: body.email, name: body.name });
    return c.body(null, 204);
  })
  .post("/send-email", async (c) => {
    const { body, idempotencyKey } = await verifyHook(c.req.raw, secret, "send-email");
    if (idempotencyKey && (await alreadySent(idempotencyKey))) return c.body(null, 204);
    switch (body.type) {
      case "sign-in-code":
        await sendSignInCode(body.to, body.data.code, body.data.expiresInMinutes);
        break;
      case "magic-link": // server 0.1.4+
      case "reset-password": // server 0.1.4+
        await sendTimedLinkEmail(body.type, body.to, body.data.url, body.data.expiresInMinutes);
        break;
      case "verify-email":
      case "delete-account":
        await sendLinkEmail(body.type, body.to, body.data.url);
        break;
      case "change-email":
        await sendChangeEmail(body.to, body.data.url, body.data.newEmail);
        break;
      case "org-invite":
        await sendInvite(body.to, body.data);
        break;
    }
    return c.body(null, 204);
  })
  .onError((error, c) => {
    if (error instanceof HookVerificationError || error instanceof HookPayloadError) {
      return c.json({ code: error.name }, error.status); // 401 or 400
    }
    throw error;
  });

app.route("/auth-hooks", hooks);
```

Never log `body.data` from `send-email`: it holds sign-in codes and links.

Also exported: `verifyHookRequest` (signature only, returns the parsed JSON as `unknown`), `parseHookPayload`, `verifyHookSignature`, and for tests and fakes `signHookPayload` / `signedHookHeaders`. The types are `CanSignUpPayload` (with `SignUpProvider`: `email-password`, `email-otp`, `magic-link`, `apple`, `google`, or a newer value), `CanSignUpResponse`, `UserCreatedPayload`, and `SendEmailPayload`, a union keyed on `type`.

## Develop

```sh
bun install
bun run check        # typecheck, lint, unit tests, build, smoke test on Node and Bun
bun run test         # unit tests (Node)
bun run test:bun     # unit tests under the Bun runtime
```

The unit tests run against local ES256 keys and a mock JWKS server, with no Docker needed. `test/vectors/hook-signatures.json` holds signature vectors generated with `node:crypto`, which other language ports can reuse.

### Integration tests

These run against the real server image, using the server repo's `compose.yaml` on this repo's ports (auth 3110, fake backend 3210, Postgres 5435):

```sh
scripts/stack.sh up            # expects the server checkout at ../server
bun run test:integration       # signs in with an email code from the fake backend, mints /api/auth/token, verifies it
scripts/stack.sh down
```

They're skipped unless `AUTH_KIT_INTEGRATION=1` is set. See `.env.example` for the URLs and the expected issuer and audience.
