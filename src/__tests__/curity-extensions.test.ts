import { describe, expect, it } from "vitest";
import {
  ADMIN_ONLY_TOOLS,
  base32Decode,
  curityToolDefinitions,
  filterTools,
  findOtpSecret,
  mergeFlexibleAssetTraits,
  stripOtpSecrets,
  toolEnabled,
  totp,
} from "../curity-extensions.js";

// RFC 6238 Appendix B: ASCII "12345678901234567890" (SHA1), 8-digit codes; we use the last 6 digits.
const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

describe("totp (RFC 6238)", () => {
  it.each([
    [59, "287082"],
    [1111111109, "081804"],
    [1111111111, "050471"],
    [1234567890, "005924"],
    [2000000000, "279037"],
    [20000000000, "353130"],
  ])("t=%i -> %s", (t, code) => {
    expect(totp(RFC_SECRET, t * 1000).code).toBe(code);
  });
  it("reports seconds remaining in the 30 s step", () => {
    expect(totp(RFC_SECRET, 59_000).secondsRemaining).toBe(1);
    expect(totp(RFC_SECRET, 60_000).secondsRemaining).toBe(30);
  });
  it("accepts spaced / lower-case Base32 and rejects junk", () => {
    expect(base32Decode("gezd gnbv").length).toBe(5);
    expect(() => base32Decode("not!base32")).toThrow();
  });
});

describe("env gating", () => {
  const off = {} as NodeJS.ProcessEnv;
  const admin = { ITGLUE_ADMIN_TOOLS: "true" } as NodeJS.ProcessEnv;
  const full = { ITGLUE_ADMIN_TOOLS: "true", ITGLUE_ALLOW_PASSWORD_VALUES: "true" } as NodeJS.ProcessEnv;
  it("default instance exposes none of the admin tools", () => {
    for (const t of ADMIN_ONLY_TOOLS) expect(toolEnabled(t, off)).toBe(false);
    expect(toolEnabled("get_password", off)).toBe(true);
    expect(filterTools(curityToolDefinitions, off)).toHaveLength(0);
  });
  it("admin instance without password values hides only get_password_otp", () => {
    expect(filterTools(curityToolDefinitions, admin).map((t) => t.name)).not.toContain("get_password_otp");
    expect(toolEnabled("create_document_folder", admin)).toBe(true);
    expect(toolEnabled("update_document", admin)).toBe(true);
  });
  it("document-tools instance exposes only the four document/folder tools", () => {
    const doc = { ITGLUE_DOCUMENT_TOOLS: "true" } as NodeJS.ProcessEnv;
    for (const t of ["update_document", "delete_document", "create_document_folder", "delete_document_folder"]) {
      expect(toolEnabled(t, doc)).toBe(true);
    }
    for (const t of ["create_flexible_asset", "update_flexible_asset", "get_password_otp"]) {
      expect(toolEnabled(t, doc)).toBe(false);
    }
    const docPw = { ITGLUE_DOCUMENT_TOOLS: "true", ITGLUE_ALLOW_PASSWORD_VALUES: "true" } as NodeJS.ProcessEnv;
    expect(toolEnabled("get_password_otp", docPw)).toBe(false);
  });
  it("full instance exposes everything", () => {
    expect(filterTools(curityToolDefinitions, full)).toHaveLength(curityToolDefinitions.length);
    expect(toolEnabled("get_password_otp", full)).toBe(true);
  });
});

describe("TOTP seeds never leave the server", () => {
  const rec = { id: "1", name: "x", password: "p", otpSecret: "JBSWY3DPEHPK3PXP", nested: { "otp-secret": "AAAA" } };
  it("strips every casing and flags it as configured", () => {
    const s = stripOtpSecrets(rec) as Record<string, unknown>;
    expect(JSON.stringify(s)).not.toContain("JBSWY3DPEHPK3PXP");
    expect(JSON.stringify(s)).not.toContain("AAAA");
    expect(s.otpConfigured).toBe(true);
  });
  it("finds the seed for server-side code generation", () => {
    expect(findOtpSecret(rec)).toBe("JBSWY3DPEHPK3PXP");
    expect(findOtpSecret({ id: 1 })).toBeUndefined();
  });
});

describe("mergeFlexibleAssetTraits", () => {
  const fields = [
    { nameKey: "name", kind: "Text" },
    { nameKey: "admin-email", kind: "Text" },
    { nameKey: "servers", kind: "Tag" },
    { nameKey: "admin-password", kind: "Password" },
  ];
  it("keeps untouched traits with IT Glue's own keys and tag ids", () => {
    const r = mergeFlexibleAssetTraits(
      { name: "Email", adminEmail: "a@b.c", servers: { type: "Configurations", values: [{ id: 5, name: "s1" }] } },
      { "admin-email": "new@b.c" }, fields);
    expect(r.refused).toBeUndefined();
    expect(r.traits).toEqual({ name: "Email", "admin-email": "new@b.c", servers: [5] });
  });
  it("refuses to drop a stored password field", () => {
    const r = mergeFlexibleAssetTraits({ name: "x", adminPassword: "secret" }, { name: "y" }, fields);
    expect(r.refused).toMatch(/admin-password/);
  });
  it("refuses unknown trait keys", () => {
    expect(mergeFlexibleAssetTraits({}, { adminEmail: "x" }, fields).refused).toMatch(/unknown trait/);
  });
});
