import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, readdir, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

const [argument, verifyDirectory] = process.argv.slice(2);
const verifyOnly = argument === "--verify";
const directory = verifyOnly ? verifyDirectory : argument;
const { VERSION: version, VERSION_HASH: versionHash } = process.env;
const encodedKey = process.env.KOMARI_UPDATE_SIGNING_KEY?.trim();
const requireSignature = process.env.REQUIRE_UPDATE_SIGNATURE === "1";
const builtInKey = (await readFile(new URL("../../pkg/selfupdate/publisher-key.txt", import.meta.url), "utf8")).trim();
const override = process.env.KOMARI_UPDATE_SIGNING_PUBLIC_KEY?.trim();
if (process.env.GITHUB_REPOSITORY?.toLowerCase() === "r11234567/komari" && override && override !== builtInKey) {
  throw new Error("The official release key must match the public key embedded in Komari.");
}
const trustedKey = override || builtInKey;
let key;
if (!verifyOnly && encodedKey) {
  const der = Buffer.from(encodedKey, "base64");
  if (der.toString("base64") !== encodedKey) {
    throw new Error("KOMARI_UPDATE_SIGNING_KEY must be base64-encoded PKCS#8.");
  }
  key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("KOMARI_UPDATE_SIGNING_KEY must be an Ed25519 key.");
  }
}
if (requireSignature && !verifyOnly) {
  if (!key) throw new Error("Stable publication requires KOMARI_UPDATE_SIGNING_KEY.");
  const actual = createPublicKey(key).export({ format: "jwk" }).x;
  if (Buffer.from(actual, "base64url").toString("base64") !== trustedKey) {
    throw new Error("Stable publication requires the independently trusted KOMARI_UPDATE_SIGNING_PUBLIC_KEY to match.");
  }
}
if (directory === "--check-key") process.exit(0);
if (!directory || !version || !/^[a-zA-Z0-9]{7}$/.test(versionHash ?? "")) {
  throw new Error("Update manifest requires an asset directory, VERSION and VERSION_HASH.");
}

const pattern = /^komari-(linux|windows)-([a-zA-Z0-9]+)(?:\.exe)?$/;
const assets = [];
for (const name of (await readdir(directory)).sort()) {
  const match = name.match(pattern);
  if (!match) continue;
  const path = join(directory, name);
  const file = await stat(path);
  if (!file.isFile() || file.size === 0) {
    throw new Error(`Invalid update asset: ${name}`);
  }
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  assets.push({
    name, os: match[1], arch: match[2], size: file.size, sha256: hash.digest("hex"),
  });
}
if (assets.length === 0) {
  throw new Error("No update binaries found.");
}

const content = Buffer.from(JSON.stringify({
  schema: 1, version, version_hash: versionHash, assets,
}, null, 2) + "\n");
if (verifyOnly) {
  const publicKey = Buffer.from(trustedKey, "base64");
  if (publicKey.length !== 32) throw new Error("Missing raw Ed25519 update public key.");
  const trusted = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey.toString("base64url") }, format: "jwk" });
  const actual = await readFile(join(directory, "komari-update.json"));
  const signature = await readFile(join(directory, "komari-update.json.sig"));
  if (!actual.equals(content) || !verify(null, actual, trusted, signature)) {
    throw new Error("Update files do not match the signed manifest.");
  }
  process.exit(0);
}
await writeFile(join(directory, "komari-update.json"), content);
if (key) {
  await writeFile(join(directory, "komari-update.json.sig"), sign(null, content, key));
} else {
  process.stderr.write("Update signing key unavailable. This build cannot be installed by panel self-update.\n");
}
