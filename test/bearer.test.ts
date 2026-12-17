import { describe, expect, it } from "vitest";
import { extractBearerToken, MalformedTokenError } from "../src/index.js";

describe("extractBearerToken", () => {
  it.each([
    ["Bearer abc.def.ghi", "abc.def.ghi"],
    ["bearer abc.def.ghi", "abc.def.ghi"],
    ["BEARER   abc-_.def~+/=", "abc-_.def~+/="],
    ["Bearer abc ", "abc"],
  ])("%j → %j", (header, token) => {
    expect(extractBearerToken(header)).toBe(token);
  });

  it.each([null, undefined, "", "   "])("no header (%j) → null", (header) => {
    expect(extractBearerToken(header)).toBeNull();
  });

  it.each(["Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "Bearer a b", "Token abc", "abc.def.ghi"])(
    "%j → MalformedTokenError",
    (header) => {
      expect(() => extractBearerToken(header)).toThrow(MalformedTokenError);
    },
  );

  it("reads Request and Headers", () => {
    const headers = new Headers({ Authorization: "Bearer t1" });
    expect(extractBearerToken(headers)).toBe("t1");
    expect(extractBearerToken(new Request("http://x/", { headers }))).toBe("t1");
    expect(extractBearerToken(new Request("http://x/"))).toBeNull();
  });
});
