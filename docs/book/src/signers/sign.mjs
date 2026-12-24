// Signs a tenant-guard v1 token (Node.js 16 or later).
import { createHmac, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// `key` is the content of the key file, as bytes, without surrounding whitespace.
export function tenantToken(tenant, key, ttl = 3600, actor = "") {
  const b64 = (data) => Buffer.from(data).toString("base64url");
  const expiry = Math.floor(Date.now() / 1000) + ttl;
  const payload = ["v1", b64(String(tenant)), b64(actor), expiry, b64(randomBytes(12))].join(".");
  return payload + "." + createHmac("sha256", key).update(payload).digest("base64url");
}

// node sign.mjs <tenant> <key file> [actor]
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const key = Buffer.from(readFileSync(process.argv[3], "latin1").trim(), "latin1");
  console.log(tenantToken(process.argv[2], key, 3600, process.argv[4] ?? ""));
}
