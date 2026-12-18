# @geoctrl/auth-kit-backend-ts

The TypeScript backend kit for [auth-kit](https://github.com/geoctrl/auth-kit-server). It runs on Bun and Node 22+, works with any framework, and its only runtime dependency is [`jose`](https://github.com/panva/jose).

- **Token checks:** verifies the JWTs the auth-kit server issues. It fetches and caches the server's JWKS, checks the ES256 signature, `exp`, `iss` and `aud`, and returns a typed `AuthUser`.
- **Hook checks** (`@geoctrl/auth-kit-backend-ts/hooks`): verifies the signed calls the auth service makes to your backend (`can-sign-up`, `user-created`, `send-email`) and returns typed payloads.
- **Optional Hono middleware** (`@geoctrl/auth-kit-backend-ts/hono`).

The server, its contract (endpoints, JWT claims, hook bodies) and the other clients are at [geoctrl/auth-kit-server](https://github.com/geoctrl/auth-kit-server); the contract is [docs/contract.md](https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md).

## Supported server versions

| auth-kit-backend-ts | auth-kit server                                                           |
| ------------------- | ------------------------------------------------------------------------- |
| 0.1.x               | `>=0.1.0 <0.2.0` (tested against `ghcr.io/geoctrl/auth-kit-server:0.1.4`) |

The range is also exported as `SUPPORTED_SERVER` and recorded in `package.json` under `authKit.supportedServer`.

## Install

```sh
npm install @geoctrl/auth-kit-backend-ts     # or: bun add / pnpm add / yarn add
```

It's a public npm package, so no token or registry setup is needed. Hono is an optional peer dependency (v4.6+ or v5). Install it only if you use the Hono middleware.

## Configure

```ts
import { createTokenChecker } from "@geoctrl/auth-kit-backend-ts";

export const checker = createTokenChecker({
  authUrl: process.env.AUTH_URL!, // e.g. https://auth.example.com
  issuer: process.env.AUTH_URL!, // the server's JWT_ISSUER (defaults to its BETTER_AUTH_URL)
  audience: process.env.JWT_AUDIENCE!, // the server's JWT_AUDIENCE, e.g. https://api.example.com
});
```

| Option           | Required         |                                                                                    |
| ---------------- | ---------------- | ---------------------------------------------------------------------------------- |
| `authUrl`        | one of these two | Auth service origin. The JWKS is read from `<origin>/api/auth/jwks`.               |
| `jwksUrl`        |                  | Full JWKS URL, if the server isn't on the default base path.                       |
| `issuer`         | yes              | Expected `iss`.                                                                    |
| `audience`       | yes              | Expected `aud`.                                                                    |
| `clockTolerance` |                  | Allowed clock skew in seconds. Default `5`.                                        |
| `cooldownMs`     |                  | Minimum gap between refetches caused by an unknown `kid`. Default `30000`.         |
| `cacheMaxAgeMs`  |                  | How long fetched keys are used before the next refetch. Default `600000` (10 min). |
| `timeoutMs`      |                  | JWKS fetch timeout. Default `5000`.                                                |
| `fetch`          |                  | A custom `fetch`.                                                                  |

The library reads no environment variables; your app passes them in.

## Verify tokens

Clients send `Authorization: Bearer <jwt>`, using a JWT minted by the server's `GET /api/auth/token`.

```ts
const user = await checker.verify(jwt);
// { id, email, emailVerified, name, orgId?, orgRole? }

// Or let it read the Authorization header. It accepts a web Request, a Headers object,
// or the header's value as a string.
const user = await checker.verifyRequest(request);
const user = await checker.verifyRequest(req.headers.authorization); // Express, Fastify, node:http…

await checker.refreshKeys(); // optional, at startup: fail fast if the auth service is unreachable
```

Every failure is a `TokenCheckError` with a stable `code` and the HTTP `status` to answer with. For example, in Express:

```ts
import { TokenCheckError } from "@geoctrl/auth-kit-backend-ts";

app.use("/api", async (req, res, next) => {
  try {
    res.locals.user = await checker.verifyRequest(req.headers.authorization);
    next();
  } catch (error) {
    if (!(error instanceof TokenCheckError)) return next(error);
    if (error.status === 401) res.set("WWW-Authenticate", 'Bearer error="invalid_token"');
    res.status(error.status).json({ code: error.code, message: error.message });
  }
});
```

| Class                  | `code`             | `status` | When                                                                                                                     |
| ---------------------- | ------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------ |
| `MissingTokenError`    | `token_missing`    | 401      | No `Authorization` header, or an empty token                                                                             |
| `MalformedTokenError`  | `token_malformed`  | 401      | Not a JWT, not `Bearer …`, or not ES256                                                                                  |
| `TokenExpiredError`    | `token_expired`    | 401      | `exp` has passed. The client mints a new JWT and retries once.                                                           |
| `BadSignatureError`    | `bad_signature`    | 401      | Signature doesn't match                                                                                                  |
| `UnknownKeyError`      | `unknown_key`      | 401      | `kid` not in the JWKS, even after a refetch                                                                              |
| `WrongIssuerError`     | `wrong_issuer`     | 401      | `iss` mismatch                                                                                                           |
| `WrongAudienceError`   | `wrong_audience`   | 401      | `aud` mismatch                                                                                                           |
| `InvalidClaimsError`   | `invalid_claims`   | 401      | Missing `sub`/`iat`/`exp`, claims of the wrong type, `nbf` in the future                                                 |
| `JwksUnreachableError` | `jwks_unreachable` | **503**  | Keys couldn't be fetched (network, timeout, non-200, bad JSON). The token may be fine, so the client shouldn't sign out. |

**Keys:** the JWKS is fetched on first use and cached for `cacheMaxAgeMs`. A token with an unknown `kid` (say, after the server rotates keys) triggers one refetch. Unknown kids cause at most one fetch per `cooldownMs`, so a flood of junk tokens can't hammer the auth service.

`extractBearerToken(source)` is exported on its own too. It returns `null` when there's no header and throws `MalformedTokenError` for a header that isn't `Bearer <token>`.

**Your users table:** the first time you see a user id, create its row if it's missing. The `user-created` hook is best effort and can be lost.

### Admin "act as" (`X-Act-As`)

Acting as another user is up to your backend. The token always identifies the real caller. Check that caller's rights, then swap in the target user:

```ts
let user = await checker.verifyRequest(authorizationHeader);
const actAs = headers["x-act-as"];
if (actAs) {
  if (!(await isAdmin(user.id))) throw new Forbidden();
  const target = await loadAuthUser(actAs); // from your own users table
  if (!target) throw new NotFound();
  await audit("act-as", { admin: user.id, target: target.id });
  user = target;
}
```

How you decide who is an admin is up to the app (a column in its own table, or `orgRole` in B2B apps). Nothing about it is in the token.

## Verify hooks (auth service → your backend)

The auth service calls `POST <AUTH_HOOKS_URL>/<hook>` with these headers:

- `X-Auth-Kit-Timestamp`: unix seconds
- `X-Auth-Kit-Signature`: `v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>`
- `Idempotency-Key`: the same on the service's one retry

The signature covers the **raw** body, so verify before parsing, or keep the raw text.

**With a web `Request`** (Bun, Deno, Hono, Next.js route handlers…), `verifyHook` checks the signature, the 300 s timestamp window and the body shape in one call:

```ts
import { verifyHook } from "@geoctrl/auth-kit-backend-ts/hooks";

const { body, idempotencyKey } = await verifyHook(request, process.env.AUTH_HOOKS_SECRET!, "send-email");
```

**Without one** (Express, Fastify, node:http), use `verifyHookSignature` with the raw body, then `parseHookPayload`:

```ts
import express from "express";
import {
  HookPayloadError,
  HookVerificationError,
  parseHookPayload,
  verifyHookSignature,
} from "@geoctrl/auth-kit-backend-ts/hooks";

const secret = process.env.AUTH_HOOKS_SECRET!; // or [newSecret, oldSecret] while rotating

app.post("/auth-hooks/send-email", express.text({ type: "application/json" }), async (req, res) => {
  try {
    await verifyHookSignature(secret, req.body, req.get("X-Auth-Kit-Timestamp"), req.get("X-Auth-Kit-Signature"));
    const email = parseHookPayload("send-email", JSON.parse(req.body));
    const key = req.get("Idempotency-Key");
    if (key && (await alreadySent(key))) return res.sendStatus(204);

    switch (email.type) {
      case "sign-in-code":
        await sendSignInCode(email.to, email.data.code, email.data.expiresInMinutes);
        break;
      case "magic-link": // server 0.1.4+
      case "reset-password": // server 0.1.4+
        await sendTimedLinkEmail(email.type, email.to, email.data.url, email.data.expiresInMinutes);
        break;
      case "verify-email":
      case "delete-account":
        await sendLinkEmail(email.type, email.to, email.data.url);
        break;
      case "change-email":
        await sendChangeEmail(email.to, email.data.url, email.data.newEmail);
        break;
      case "org-invite":
        await sendInvite(email.to, email.data);
        break;
    }
    res.sendStatus(204);
  } catch (error) {
    if (error instanceof HookVerificationError) return res.sendStatus(401);
    if (error instanceof HookPayloadError || error instanceof SyntaxError) return res.sendStatus(400);
    throw error;
  }
});
```

The other two hooks work the same way:

| Hook           | Payload type                                                                                                                                                | Answer                                                                         |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `can-sign-up`  | `CanSignUpPayload { email, provider }`. `provider` is a `SignUpProvider`: `email-password`, `email-otp`, `magic-link`, `apple`, `google`, or a newer value. | `{ allow: true }` or `{ allow: false, message }`. An error counts as a denial. |
| `user-created` | `UserCreatedPayload { id, email, name, emailVerified, createdAt }`                                                                                          | any 2xx                                                                        |
| `send-email`   | `SendEmailPayload`, a union keyed on `type`                                                                                                                 | any 2xx. Otherwise the user's auth call fails with 502.                        |

Never log `data` from `send-email`: it holds sign-in codes and links.

Also exported: `verifyHookRequest` (checks the signature on a web `Request` and returns the parsed JSON as `unknown`), and for tests and fakes `signHookPayload` / `signedHookHeaders`.

## Optional: Hono

```ts
import { Hono } from "hono";
import { type AuthEnv, authMiddleware, optionalAuthMiddleware } from "@geoctrl/auth-kit-backend-ts/hono";
import { HookPayloadError, HookVerificationError, verifyHook } from "@geoctrl/auth-kit-backend-ts/hooks";

const app = new Hono()
  .get("/me", authMiddleware(checker), (c) => c.json(c.get("authUser")))
  .get("/recipes", optionalAuthMiddleware(checker), (c) => c.json({ signedIn: c.get("authUser") !== null }));

const api = new Hono<AuthEnv>().use(authMiddleware(checker)); // a whole group

const hooks = new Hono()
  .post("/can-sign-up", async (c) => {
    const { body } = await verifyHook(c.req.raw, secret, "can-sign-up");
    return c.json(
      (await isOnBetaList(body.email)) ? { allow: true } : { allow: false, message: "We're invite-only for now." },
    );
  })
  .onError((error, c) => {
    if (error instanceof HookVerificationError || error instanceof HookPayloadError) {
      return c.json({ code: error.name }, error.status); // 401 or 400
    }
    throw error;
  });
app.route("/auth-hooks", hooks);
```

- `authMiddleware` answers **401** with JSON `{ code, message }` and an RFC 6750 `WWW-Authenticate` header (`Bearer` alone when no token was sent, `error="invalid_token"` otherwise). It answers **503** when the JWKS is unreachable.
- `optionalAuthMiddleware` lets requests with no `Authorization` header through, with `authUser = null`. A token that is present but invalid still gets a 401, so the client knows to refresh instead of quietly acting signed out.
- Options: `realm` for the challenge, and `onError(c, error)` to shape the response yourself. Types: `AuthEnv` / `OptionalAuthEnv`.
- Hono is used only for types. The `./hono` entry imports nothing from it at runtime.

## Develop

```sh
bun install
bun run check        # typecheck, lint, unit tests, build, smoke test of dist/ on Node and Bun
bun run test         # unit tests (Node)
bun run test:bun     # unit tests under the Bun runtime
```

The unit tests run against local ES256 keys and a mock JWKS server, with no Docker needed. `test/vectors/hook-signatures.json` holds signature vectors generated with `node:crypto`, which ports to other languages can reuse. If a checkout of [auth-kit-server](https://github.com/geoctrl/auth-kit-server) sits next to this one (`../server`, or set `AUTH_KIT_SERVER_DIR`), a test also checks the email types against its `contract/hooks.schema.json`.

To work on an app and this package together, run `bun link` here, then `bun link @geoctrl/auth-kit-backend-ts` in the app.

### Integration tests

These run against a real server stack, using the server repo's `compose.yaml` on ports 3110 (auth), 3210 (fake backend) and 5435 (Postgres):

```sh
git clone https://github.com/geoctrl/auth-kit-server ../server
scripts/stack.sh up            # builds or reuses the image; AUTH_KIT_IMAGE=ghcr.io/geoctrl/auth-kit-server:0.1.4 uses the published one
bun run test:integration       # email-code sign-in via the fake backend, /api/auth/token, verify, real hook bodies
scripts/stack.sh down
```

They're skipped unless `AUTH_KIT_INTEGRATION=1` is set; see `.env.example`. In CI, set the repository variable `AUTH_KIT_INTEGRATION` to `1` to run them.

## License

[MIT](LICENSE)
