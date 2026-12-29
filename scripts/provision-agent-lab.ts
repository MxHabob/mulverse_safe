// Create a new private, simulation-only lab directory. No keys are printed or sent.
import {
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  createHash,
} from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { isIP } from "node:net";

const [, , output, origin, address] = process.argv;
if (!output || !origin || !isIP(address ?? ""))
  throw new Error("Expected NEW_DIRECTORY HTTPS_ORIGIN MANAGEMENT_IP");
const url = new URL(origin);
if (
  url.protocol !== "https:" ||
  url.username ||
  url.password ||
  url.search ||
  url.hash ||
  url.pathname !== "/"
)
  throw new Error("Use a dedicated HTTPS origin");
const dir = resolve(output);
const root = resolve(import.meta.dir, "..");
if (dir === root || dir.startsWith(root + "/") || dir.startsWith(root + "\\"))
  throw new Error("Choose a private directory outside the repository");
await mkdir(dir, { mode: 0o700 });
const save = async (name: string, data: unknown) =>
  writeFile(
    join(dir, name),
    typeof data === "string" ? data : JSON.stringify(data, null, 2),
    { mode: 0o600, flag: "wx" },
  );
const organization_id = randomUUID(),
  device_id = randomUUID();
const credential = (role: unknown) => {
  const key = randomBytes(32).toString("hex");
  return {
    key,
    entry: { role, sha256: createHash("sha256").update(key).digest("hex") },
  };
};
const endpoint = credential({ endpoint: device_id }),
  responder = credential({ responder: randomUUID() }),
  gateway = credential("gateway");
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const seed = privateKey.export({ format: "jwk" }).d;
const pub = publicKey.export({ format: "jwk" }).x;
if (!seed || !pub) throw new Error("Cannot export signing key");
await save("signing.key", Buffer.from(seed, "base64url").toString("hex"));
await save("tenants.json", [
  {
    organization_id,
    policy_version: 1,
    retention_days: 7,
    auto_isolate: false,
    response_devices: [device_id],
    credentials: [endpoint.entry, responder.entry, gateway.entry],
  },
]);
await save("agent.json", {
  organization_id,
  device_id,
  api_url: url.origin,
  management_ip: address,
  endpoint_key: endpoint.key,
  policy_public_key: Buffer.from(pub, "base64url").toString("hex"),
  minimum_policy_version: 1,
  enforce: false,
  allow_isolation: false,
  detection: {
    malicious_sha256: [],
    malicious_ips: [],
    protected_files: ["C:\\Windows\\System32\\drivers\\etc\\hosts"],
  },
});
await save("responder.key", responder.key);
await save("gateway.key", gateway.key);
console.log("Created lab configuration with live enforcement disabled.");
