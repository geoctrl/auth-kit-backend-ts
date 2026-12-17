import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, type JWK, type JWTPayload, SignJWT } from "jose";

export const ISSUER = "http://auth.test";
export const AUDIENCE = "https://api.test";

export interface TestKey {
  kid: string;
  privateKey: CryptoKey;
  jwk: JWK;
}

export async function makeKey(kid: string = crypto.randomUUID()): Promise<TestKey> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig" };
  return { kid, privateKey, jwk };
}

export const baseClaims = {
  sub: "user_123",
  email: "a@b.com",
  email_verified: true,
  name: "Ada",
};

export interface SignOptions {
  claims?: Record<string, unknown>;
  issuer?: string;
  audience?: string;
  /** Seconds from now; negative = already expired. */
  expiresIn?: number;
  kid?: string | null;
  omit?: string[];
}

export async function signToken(key: TestKey, options: SignOptions = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload: JWTPayload = {
    ...baseClaims,
    iss: options.issuer ?? ISSUER,
    aud: options.audience ?? AUDIENCE,
    iat: now,
    exp: now + (options.expiresIn ?? 900),
    ...options.claims,
  };
  for (const k of options.omit ?? []) delete payload[k];
  const header: { alg: string; kid?: string } = { alg: "ES256" };
  if (options.kid !== null) header.kid = options.kid ?? key.kid;
  return new SignJWT(payload).setProtectedHeader(header).sign(key.privateKey);
}

/** A local JWKS endpoint whose keys and behaviour tests can change. */
export class MockJwksServer {
  keys: JWK[] = [];
  requests = 0;
  /** "ok", an HTTP status to answer with, "bad-json", "bad-shape", or "hang". */
  mode: "ok" | "bad-json" | "bad-shape" | "hang" | number = "ok";
  private server: Server | undefined;
  url = "";

  async start(): Promise<this> {
    this.server = createServer((req, res) => {
      if (req.url !== "/api/auth/jwks") {
        res.writeHead(404).end();
        return;
      }
      this.requests++;
      if (this.mode === "hang") return; // never answer
      if (typeof this.mode === "number") {
        res.writeHead(this.mode).end("nope");
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      if (this.mode === "bad-json") res.end("{not json");
      else if (this.mode === "bad-shape") res.end(JSON.stringify({ nope: true }));
      else res.end(JSON.stringify({ keys: this.keys }));
    });
    await new Promise<void>((resolve) => this.server?.listen(0, "127.0.0.1", resolve));
    const { port } = this.server.address() as AddressInfo;
    this.url = `http://127.0.0.1:${port}`;
    return this;
  }

  async stop(): Promise<void> {
    const server = this.server;
    if (!server) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    this.server = undefined;
  }
}
