// Checks the email types against the server's contract/hooks.schema.json when a server checkout
// sits next to this repo (../server, or AUTH_KIT_SERVER_DIR). Skipped otherwise, e.g. in CI.
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { EMAIL_TYPES, parseHookPayload } from "../src/hooks/index.js";

const serverDir = process.env.AUTH_KIT_SERVER_DIR ?? fileURLToPath(new URL("../../server", import.meta.url));
const schemaPath = `${serverDir}/contract/hooks.schema.json`;
const present = existsSync(schemaPath);

interface EmailSchema {
  properties: { data: { required: string[] } };
}

describe.skipIf(!present)("server contract/hooks.schema.json", () => {
  const schema = present
    ? (JSON.parse(readFileSync(schemaPath, "utf8")) as { $defs: { email: Record<string, EmailSchema> } })
    : undefined;
  const emails = schema?.$defs.email ?? {};

  it("has exactly our email types", () => {
    expect(Object.keys(emails).sort()).toEqual([...EMAIL_TYPES].sort());
  });

  it.each(Object.entries(emails))("%s: we require the schema's data fields", (type, def) => {
    const required = def.properties.data.required;
    const full = Object.fromEntries(required.map((k) => [k, k === "expiresInMinutes" ? 10 : "x"]));
    expect(() => parseHookPayload("send-email", { type, to: "a@b.com", data: full })).not.toThrow();
    for (const k of required) {
      const { [k]: _dropped, ...partial } = full;
      expect(() => parseHookPayload("send-email", { type, to: "a@b.com", data: partial })).toThrow();
    }
  });
});
