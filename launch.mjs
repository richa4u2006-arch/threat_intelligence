import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, constants, existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { setTimeout as wait } from "node:timers/promises";
import { createServer } from "node:net";

const mode = process.argv[2];
const windows = process.platform === "win32";
const python = windows ? ".venv/Scripts/python.exe" : ".venv/bin/python";
const next = "node_modules/next/dist/bin/next";
const host = "127.0.0.1";
const devPort = 8343;
const run = (cmd, ...args) => execFileSync(cmd, args, { stdio: "inherit" });

function ensure(stamp, files, ready, action) {
  const hash = createHash("sha256").update(process.version);
  for (const file of files.sort()) hash.update(file).update(readFileSync(file));
  const key = hash.digest("hex");
  if (ready && existsSync(stamp) && readFileSync(stamp, "utf8") === key) return;
  action();
  writeFileSync(stamp, key);
}

function setup() {
  if (Number(process.versions.node.split(".")[0]) < 22)
    throw Error("Install Node.js 24 LTS with npm.");
  if (!existsSync(".env")) {
    copyFileSync(".env.example", ".env", constants.COPYFILE_EXCL);
    console.log("Created .env. Add your own provider keys there before checking a site.");
  }
  if (!existsSync(python)) {
    const candidates = windows ? [["python"], ["py", "-3"]] : [["python3"], ["python"]];
    const found = candidates.find(([cmd, ...args]) =>
      spawnSync(cmd, [...args, "-c", "import sys; sys.exit(sys.version_info < (3,11))"]).status === 0);
    if (!found) throw Error("Install Python 3.11 or newer with pip and venv, then retry.");
    run(...found, "-m", "venv", ".venv");
  }
  ensure(".venv/.trustissues", ["requirements.txt"],
    spawnSync(python, ["-c", "import server.main"]).status === 0,
    () => run(python, "-m", "pip", "install", "-r", "requirements.txt"));
  ensure("node_modules/.trustissues", ["package.json", "package-lock.json"], existsSync(next),
    () => run(process.execPath, process.env.npm_execpath, "ci", "--no-audit", "--no-fund"));
}

const children = new Set();
function stop(code) {
  process.exitCode = code;
  for (const child of children) {
    if (windows) spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    else child.kill();
  }
  children.clear();
}

function start(cmd, ...args) {
  const child = spawn(cmd, args, { stdio: "inherit" });
  children.add(child);
  child.on("error", (error) => console.error(error.message));
  child.on("close", (code) => {
    if (children.delete(child)) stop(code ?? 1);
  });
}

function checkPort(port) {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", () => reject(Error(`Cannot use ${host}:${port}. Check for a running server.`)));
    probe.listen(port, host, () => probe.close(resolve));
  });
}

async function serve() {
  const dev = mode === "dev";
  const port = dev ? "8342" : "8341";
  await checkPort(Number(port));
  if (dev) await checkPort(devPort);
  if (!dev) {
    const sources = ["package.json", "package-lock.json", "next.config.mjs", "tsconfig.json"];
    for (const dir of ["app", "public"])
      for (const item of readdirSync(dir, { recursive: true, withFileTypes: true }))
        if (item.isFile()) sources.push(item.parentPath + "/" + item.name);
    ensure(".next/.trustissues", sources, existsSync("out/index.html"),
      () => run(process.execPath, next, "build", "--webpack"));
  }
  const url = "http://" + host + ":" + port;
  process.on("SIGINT", () => stop(0));
  process.on("SIGTERM", () => stop(0));
  start(python, "-m", "uvicorn", "server.main:app", "--host", host, "--port", port,
    "--no-access-log", ...(dev ? ["--reload", "--reload-dir", "server"] : []));
  for (let i = 0; i < 100 && children.size; i++) {
    await wait(200);
    const response = await fetch(url + "/api/config", { signal: AbortSignal.timeout(500) }).catch(() => null);
    if (!response?.ok || !children.size) continue;
    const config = await response.json();
    if (!config.live || !Object.values(config.routes).some(list => list.length))
      console.warn("Live providers unavailable. Check ENABLE_LIVE and your keys in .env, then restart.");
    if (dev) start(process.execPath, next, "dev", "--webpack", "--hostname", host, "--port", String(devPort));
    else {
      console.log("Open " + url + " — Ctrl+C to stop.");
      if (windows) spawnSync(python, ["-m", "webbrowser", url]);
    }
    return;
  }
  if (children.size) throw Error("Backend startup timed out. Check port " + port + ".");
}

try {
  setup();
  if (mode !== "setup") await serve();
} catch (error) {
  console.error(error.message);
  stop(1);
}
