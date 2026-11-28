// Shared by CI and local development. Run from any directory.
const { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } = require("node:fs");
const { createHash } = require("node:crypto");
const { execFileSync, spawnSync } = require("node:child_process");
const { dirname, isAbsolute, join, relative, resolve, sep } = require("node:path");

const root = resolve(__dirname, "..");
const publicDir = join(root, "web", "public");
const web = resolve(root, process.env.WEB_SOURCE_DIR || "third_party/komari-web");
const webPath = relative(realpathSync(root), realpathSync(web));
if (!webPath.startsWith(`third_party${sep}`) || isAbsolute(webPath)) {
  throw new Error("The Web source must be an initialized submodule under third_party");
}
const dist = join(web, "dist");
// These commands are fixed internal arguments. Windows needs cmd to run npm.cmd.
const runNpm = (args, options) => process.platform === "win32"
  ? spawnSync("cmd.exe", ["/d", "/s", "/c", ["npm.cmd", ...args].join(" ")], { cwd: web, ...options, windowsHide: true })
  : spawnSync("npm", args, { cwd: web, ...options });
const git = (cwd, ...args) => execFileSync("git", ["-c", `safe.directory=${cwd.split(sep).join("/")}`, ...args], { cwd, encoding: "utf8" }).trim();
const argvs = process.argv.slice(2);
if (argvs.length > 1 || argvs.some((arg) => !["--install", "--check-only", "--check-built"].includes(arg))) {
  throw new Error("Usage: node scripts/build-frontend.cjs [--install|--check-only|--check-built]");
}

const protocol = git(join(root, "third_party", "komari-proto"), "rev-parse", "HEAD");
const webSHA = git(web, "rev-parse", "HEAD");
const nested = git(join(web, "third_party", "komari-proto"), "rev-parse", "HEAD");
const expectedWeb = process.env.KOMARI_WEB_SHA || git(root, "rev-parse", `HEAD:${webPath.split(sep).join("/")}`);
const expectedProtocol = git(root, "rev-parse", "HEAD:third_party/komari-proto");
if (webSHA !== expectedWeb) throw new Error(`Web checkout differs from the selected revision: ${webSHA} / ${expectedWeb}`);
if (protocol !== expectedProtocol || nested !== protocol) throw new Error("Panel and Web protocol gitlinks must agree with the checked-out protocol");
execFileSync(process.execPath, ["scripts/ci/check-protocol.cjs"], { cwd: web, stdio: "inherit" });
function npmRun(...args) {
  const result = runNpm(args, { stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`npm ${args.join(" ")} failed: ${result.status ?? result.signal}`);
}

function copyBundle(staged, assetPrefix, source) {
  const index = readFileSync(join(dist, "index.html"), "utf8");
  if (!index.includes(assetPrefix)) throw new Error(`Frontend index is missing ${assetPrefix}`);
  cpSync(dist, join(staged, "dist"), { recursive: true });
  if (source) cpSync(source, join(staged, "komari-theme.json"));
  return staged;
}

const digest = (data) => createHash("sha256").update(data).digest("hex");
function bundleHash(dir) {
  function list(folder) {
    return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
      const path = join(folder, entry.name);
      return entry.isDirectory() ? list(path) : [path];
    });
  }
  const entries = list(dir).map((file) => [relative(dir, file).split(sep).join("/"), digest(readFileSync(file))]);
  return digest(JSON.stringify(entries.sort(([a], [b]) => a < b ? -1 : Number(a > b))));
}

const npmVersion = runNpm(["--version"], { encoding: "utf8" });
if (npmVersion.status !== 0) throw npmVersion.error || new Error("Cannot determine npm version");
const npmRelease = npmVersion.stdout.trim();
for (const [file, actual] of [[".node-version", process.versions.node], [".npm-version", npmRelease]]) {
  const expected = readFileSync(join(root, file), "utf8").trim();
  if (expected !== actual) throw new Error(`Expected ${expected} from ${file}, found ${actual}`);
}
if (argvs.includes("--check-only")) process.exit(0);
const targets = [join(publicDir, "systemUI"), join(publicDir, "bundledThemes", "default")];
const provenance = {
  web: webSHA, protocol, node: process.versions.node, npm: npmRelease,
  lockSha256: digest(readFileSync(join(web, "package-lock.json"))),
};
if (argvs.includes("--check-built")) {
  try {
    const source = JSON.parse(readFileSync(join(targets[0], "dist", "source.json"), "utf8"));
    if (Object.entries(provenance).every(([key, value]) => source[key] === value) &&
        targets.every((dir) => existsSync(join(dir, "dist", "index.html"))) &&
        existsSync(join(targets[1], "komari-theme.json"))) process.exit(0);
  } catch (error) {
    if (error.code !== "ENOENT" && !(error instanceof SyntaxError)) throw error;
  }
  console.error("Embedded frontend is missing or does not match the current Web build inputs.");
  process.exit(1);
}
if (argvs.includes("--install")) npmRun("ci", "--no-audit");
const stage = mkdtempSync(join(publicDir, ".frontend-"));
const installed = [];
const backups = new Map();
let keepStage = false;
try {
  npmRun("run", "build:system");
  const system = copyBundle(join(stage, "system"), "/system-assets/");
  npmRun("run", "build");
  const theme = copyBundle(join(stage, "theme"), "/assets/", join(web, "komari-theme.json"));
  const source = {
    ...provenance,
    systemSha256: bundleHash(system), themeSha256: bundleHash(theme),
  };
  writeFileSync(join(system, "dist", "source.json"), JSON.stringify(source, null, 2) + "\n");
  for (const [i, staged] of [system, theme].entries()) {
    const target = targets[i];
    mkdirSync(dirname(target), { recursive: true });
    if (relative(realpathSync(publicDir), realpathSync(dirname(target))) !== relative(publicDir, dirname(target))) {
      throw new Error(`Unexpected bundle parent: ${target}`);
    }
    if (existsSync(target)) {
      const backup = join(stage, `previous-${i}`);
      renameSync(target, backup);
      backups.set(target, backup);
    }
    renameSync(staged, target);
    installed.push(target);
  }
} catch (error) {
  try {
    for (const target of installed.reverse()) renameSync(target, join(stage, `failed-${installed.indexOf(target)}`));
    for (const [target, backup] of backups) renameSync(backup, target);
  } catch (rollbackError) {
    keepStage = true;
    throw new AggregateError([error, rollbackError], `Bundle build failed; rollback files remain in ${stage}`);
  }
  throw error;
} finally {
  if (!keepStage) rmSync(stage, { recursive: true, force: true });
}
