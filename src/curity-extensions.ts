/**
 * Curity extensions (Curity-IT-Solutions/itglue-mcp, 31 Oct 2026, approved by Sheldon Hampton).
 *
 * Two env flags, both OFF by default so the shared bot instance behaves exactly as before:
 *   ITGLUE_ADMIN_TOOLS=true            exposes the admin tool set below (Muse/Cody instance only)
 *   ITGLUE_ALLOW_PASSWORD_VALUES=true  lets get_password return the password value and enables
 *                                      get_password_otp (also needs an IT Glue key with "Password Access")
 *
 * TOTP secrets (seeds) are NEVER returned by any tool, on any instance: get_password strips them and
 * get_password_otp computes the current RFC 6238 code server-side and returns only the 6 digits.
 */
import { createHmac } from "node:crypto";

/** Tools that exist only when ITGLUE_ADMIN_TOOLS=true. */
export const ADMIN_ONLY_TOOLS = new Set([
  "update_document",
  "delete_document",
  "create_document_folder",
  "delete_document_folder",
  "create_flexible_asset",
  "update_flexible_asset",
  "get_password_otp",
]);

/** Document and folder tools only (no flexible assets, no passwords). */
export const DOCUMENT_TOOLS = new Set([
  "update_document",
  "delete_document",
  "create_document_folder",
  "delete_document_folder",
]);

export const SOFT_DELETE_PREFIX = "[TO BE DELETED] ";

export function documentToolsEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.ITGLUE_DOCUMENT_TOOLS ?? "").toLowerCase() === "true";
}

/** When true, delete_document renames the document instead of deleting it. */
export function softDeleteDocuments(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.ITGLUE_SOFT_DELETE_DOCUMENTS ?? "").toLowerCase() === "true";
}

export function adminToolsEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.ITGLUE_ADMIN_TOOLS ?? "").toLowerCase() === "true";
}

export function passwordValuesAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.ITGLUE_ALLOW_PASSWORD_VALUES ?? "").toLowerCase() === "true";
}

export function toolEnabled(name: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (!ADMIN_ONLY_TOOLS.has(name)) return true;
  if (DOCUMENT_TOOLS.has(name) && documentToolsEnabled(env)) return true;
  if (!adminToolsEnabled(env)) return false;
  if (name === "get_password_otp") return passwordValuesAllowed(env);
  return true;
}

export function filterTools<T extends { name: string }>(tools: T[], env: NodeJS.ProcessEnv = process.env): T[] {
  return tools.filter((t) => toolEnabled(t.name, env));
}

const OTP_SECRET_KEYS = /^(otp[-_]?secret|otpSecret|otpsecret|totp[-_]?secret|totpSecret)$/i;

/** Recursively remove TOTP seed fields. Used on every password response. */
export function stripOtpSecrets<T>(value: T): T {
  if (Array.isArray(value)) return value.map((v) => stripOtpSecrets(v)) as unknown as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (OTP_SECRET_KEYS.test(k)) {
        out[k.replace(/secret/i, "Configured")] = Boolean(v);
        continue;
      }
      out[k] = stripOtpSecrets(v);
    }
    return out as T;
  }
  return value;
}

/** Find the TOTP seed in a password record, whatever key casing IT Glue used. */
export function findOtpSecret(record: unknown): string | undefined {
  if (!record || typeof record !== "object") return undefined;
  for (const [k, v] of Object.entries(record as Record<string, unknown>)) {
    if (OTP_SECRET_KEYS.test(k) && typeof v === "string" && v.trim()) return v;
    if (v && typeof v === "object") {
      const inner = findOtpSecret(v);
      if (inner) return inner;
    }
  }
  return undefined;
}

export function base32Decode(input: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = input.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error("TOTP secret is not valid Base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** RFC 6238 TOTP (HMAC-SHA1, 30 s step, 6 digits), the scheme IT Glue documents. */
export function totp(secret: string, nowMs: number = Date.now(), step = 30, digits = 6): { code: string; secondsRemaining: number } {
  const key = base32Decode(secret);
  const counter = Math.floor(nowMs / 1000 / step);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  const code = String(bin % 10 ** digits).padStart(digits, "0");
  const secondsRemaining = step - (Math.floor(nowMs / 1000) % step);
  return { code, secondsRemaining };
}

const camel = (s: string) => s.replace(/-([a-z0-9])/g, (_, c: string) => c.toUpperCase());

/**
 * IT Glue replaces ALL traits on a flexible-asset PATCH; traits not sent are erased. Merge the caller's
 * changes over the existing traits, restoring IT Glue's own name-keys (the client camel-cases them on read)
 * and turning tag values back into id lists. Refuses when a Password or Upload field holds a value the
 * caller didn't resend, because those can't be carried over safely.
 */
export function mergeFlexibleAssetTraits(
  existing: Record<string, unknown>,
  changes: Record<string, unknown>,
  fields: Array<{ nameKey: string; kind: string }>
): { traits: Record<string, unknown>; refused?: string } {
  const traits: Record<string, unknown> = {};
  const byCamel = new Map(fields.map((f) => [camel(f.nameKey), f]));
  const known = new Set(fields.map((f) => f.nameKey));
  for (const k of Object.keys(changes)) {
    if (!known.has(k)) {
      return { traits, refused: `unknown trait "${k}". Valid name-keys: ${[...known].join(", ")}` };
    }
  }
  for (const [k, v] of Object.entries(existing || {})) {
    const f = byCamel.get(k) ?? fields.find((x) => x.nameKey === k);
    if (!f || v === null || v === undefined || v === "") continue;
    if (f.nameKey in changes) continue;
    if (f.kind === "Password" || f.kind === "Upload") {
      return { traits, refused: `field "${f.nameKey}" (${f.kind}) has a value that can't be carried over; include it in traits or update this asset in IT Glue` };
    }
    if (f.kind === "Tag") {
      const vals = (Array.isArray(v) ? v : (v as Record<string, unknown>)?.values ?? [v]) as unknown[];
      const ids = vals.map((x) => (x && typeof x === "object" ? (x as Record<string, unknown>).id : x)).filter((x) => x !== undefined);
      traits[f.nameKey] = ids.map((x) => Number(x));
      continue;
    }
    traits[f.nameKey] = v;
  }
  Object.assign(traits, changes);
  return { traits };
}

const idSchema = {
  anyOf: [
    { type: "integer", minimum: 1 },
    { type: "string", pattern: "^[1-9][0-9]*$" },
  ],
};

export const curityToolDefinitions = [
  {
    name: "create_document_folder",
    description:
      "Create a document folder in an IT Glue organization (optionally inside a parent folder). " +
      "Use list_document_folders first to avoid duplicates and to find a parent_id.",
    annotations: { title: "Create document folder", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { ...idSchema, description: "Organization ID" },
        name: { type: "string", minLength: 1, maxLength: 255, description: "Folder name" },
        parent_id: { ...idSchema, description: "Parent folder ID (omit for a top-level folder)" },
        restricted: { type: "boolean", description: "Restrict access to the folder (default false)" },
      },
      required: ["organization_id", "name"],
    },
  },
  {
    name: "delete_document_folder",
    description:
      "Delete an EMPTY IT Glue document folder. IT Glue refuses (422) when the folder still holds documents or " +
      "sub-folders, so this cannot remove content. Confirm with the user before invoking.",
    annotations: { title: "Delete empty document folder", readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { ...idSchema, description: "Organization ID" },
        folder_id: { ...idSchema, description: "Document folder ID" },
      },
      required: ["organization_id", "folder_id"],
    },
  },
  {
    name: "create_flexible_asset",
    description:
      "Create a flexible asset in an IT Glue organization. traits are keyed by the field name-keys of the " +
      "flexible asset type (see list_flexible_asset_types; e.g. {\"name\": \"...\", \"admin-email\": \"...\"}). " +
      "Tag fields take arrays of record IDs. Never put passwords or secrets in traits.",
    annotations: { title: "Create flexible asset", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        organization_id: { ...idSchema, description: "Organization ID" },
        flexible_asset_type_id: { ...idSchema, description: "Flexible asset type ID" },
        traits: { type: "object", description: "Field values keyed by name-key", additionalProperties: true },
      },
      required: ["organization_id", "flexible_asset_type_id", "traits"],
    },
  },
  {
    name: "update_flexible_asset",
    description:
      "Update fields on an existing IT Glue flexible asset. Only the traits you supply change: the tool reads the " +
      "asset and resends every other field (IT Glue otherwise erases traits that are not sent). Refuses when a " +
      "Password or Upload field would need to be carried over.",
    annotations: { title: "Update flexible asset", readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        id: { ...idSchema, description: "Flexible asset ID" },
        traits: { type: "object", description: "Changed field values keyed by name-key", additionalProperties: true },
      },
      required: ["id", "traits"],
    },
  },
  {
    name: "get_password_otp",
    description:
      "Get the CURRENT 6-digit one-time code (TOTP) for an IT Glue password entry that has OTP configured, plus " +
      "the seconds it stays valid. The TOTP secret itself is never returned. IT Glue logs the password access.",
    annotations: { title: "Get one-time code", readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { id: { ...idSchema, description: "Password entry ID" } },
      required: ["id"],
    },
  },
];
