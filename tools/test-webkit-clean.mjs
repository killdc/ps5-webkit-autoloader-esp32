// Offline unit check for payloads/webkit_clean.js.
// Mocks the ROP pointer/syscall API with a tiny in-memory filesystem and
// verifies that webkit/shell is cleared recursively without removing itself.

import fs from "node:fs";
import assert from "node:assert/strict";

const payloadPath = new URL("../autoloader/app/0.9.0/payloads/webkit_clean.js", import.meta.url);
const runCleaner = new Function(fs.readFileSync(payloadPath, "utf8"))();

class Ptr {
  constructor(offset) {
    this.off = offset >>> 0;
    this.low = this.off;
    this.hi = 0;
  }
  add32(delta) {
    return new Ptr(this.off + delta);
  }
}

const memory = new Uint8Array(0x20000);
const write1 = (p, v) => { memory[p.off] = v & 0xff; };
const write2 = (p, v) => {
  memory[p.off] = v & 0xff;
  memory[p.off + 1] = (v >>> 8) & 0xff;
};
const write4 = (p, v) => {
  for (let i = 0; i < 4; i++) memory[p.off + i] = (v >>> (i * 8)) & 0xff;
};
const read1 = (p) => memory[p.off];
const read2 = (p) => memory[p.off] | (memory[p.off + 1] << 8);
const read4 = (p) =>
  (memory[p.off] | (memory[p.off + 1] << 8) |
   (memory[p.off + 2] << 16) | (memory[p.off + 3] << 24)) >>> 0;

function readCString(offset) {
  let text = "";
  while (memory[offset] && text.length < 0x400) {
    text += String.fromCharCode(memory[offset++]);
  }
  return text;
}

const dirs = new Map([
  ["/user/home", [
    { name: "10000001", type: 2 },
    { name: "20000002", type: 2 },
    { name: "../etc", type: 2 },
  ]],
  ["/user/home/10000001", [{ name: "webkit", type: 2 }]],
  ["/user/home/10000001/webkit", [{ name: "shell", type: 2 }]],
  ["/user/home/10000001/webkit/shell", [
    { name: "ApplicationCache.db", type: 1 },
    { name: "appcache", type: 2 },
    { name: "NKCookie.jar.db", type: 0 },
  ]],
  ["/user/home/10000001/webkit/shell/appcache", [{ name: "ApplicationCache.db-wal", type: 1 }]],
]);

const files = new Set([
  "/user/home/10000001/webkit/shell/ApplicationCache.db",
  "/user/home/10000001/webkit/shell/appcache/ApplicationCache.db-wal",
  "/user/home/10000001/webkit/shell/NKCookie.jar.db",
]);

function splitParent(path) {
  const at = path.lastIndexOf("/");
  return [path.slice(0, at) || "/", path.slice(at + 1)];
}

function removeFromParent(path) {
  const [parent, name] = splitParent(path);
  const entries = dirs.get(parent);
  if (!entries) return false;
  const at = entries.findIndex((entry) => entry.name === name);
  if (at < 0) return false;
  entries.splice(at, 1);
  return true;
}

const fdTable = new Map();
let nextFd = 1;
const calls = [];

function syscall(nr, ...args) {
  if (nr === 0x005) {
    const path = readCString(args[0].off);
    calls.push(["open", path]);
    if (!dirs.has(path)) return { low: -1, hi: -1 };
    const fd = nextFd++;
    fdTable.set(fd, { path, index: 0 });
    return { low: fd, hi: 0 };
  }
  if (nr === 0x006) {
    fdTable.delete(args[0].low);
    return { low: 0, hi: 0 };
  }
  if (nr === 0x110) {
    const state = fdTable.get(args[0].low);
    if (!state) return { low: -1, hi: -1 };
    const all = [{ name: ".", type: 2 }, { name: "..", type: 2 }, ...(dirs.get(state.path) || [])];
    if (state.index >= all.length) return { low: 0, hi: 0 };
    const entries = all.slice(state.index);
    state.index = all.length;
    let cursor = 0;
    for (const entry of entries) {
      const base = args[1].off + cursor;
      const reclen = 8 + entry.name.length;
      write2(new Ptr(base + 4), reclen);
      write1(new Ptr(base + 6), entry.type);
      write1(new Ptr(base + 7), entry.name.length);
      for (let i = 0; i < entry.name.length; i++) {
        write1(new Ptr(base + 8 + i), entry.name.charCodeAt(i));
      }
      cursor += reclen;
    }
    return { low: cursor, hi: 0 };
  }
  if (nr === 0x00a) {
    const path = readCString(args[0].off);
    calls.push(["unlink", path]);
    if (!files.delete(path) || !removeFromParent(path)) return { low: -1, hi: -1 };
    return { low: 0, hi: 0 };
  }
  if (nr === 0x089) {
    const path = readCString(args[0].off);
    calls.push(["rmdir", path]);
    if (!dirs.has(path) || !removeFromParent(path)) return { low: -1, hi: -1 };
    dirs.delete(path);
    return { low: 0, hi: 0 };
  }
  throw new Error("unexpected syscall 0x" + nr.toString(16));
}

let stopped = null;
const logs = [];
const callsMade = [];
const api = {
  p: {
    malloc: () => new Ptr(0x1000),
    read1, read2, read4, write1, write2, write4,
  },
  chain: {
    syscall: async (nr, ...args) => syscall(nr, ...args),
    call: async (rip, ...args) => {
      callsMade.push(["call", rip.off, args]);
      return { low: 0, hi: 0 };
    },
  },
  libKernelBase: new Ptr(0x80000000),
  toI64: (v) => new Ptr(v >>> 0),
  isFailure: (value) => (value.low | 0) === -1,
  log: async (message) => logs.push(message),
  args: ["noreload"],
  stopQueue: (reason) => { stopped = reason; return true; },
};

globalThis.window = {
  SYMBOLS: { libkernel: { sceKernelSendNotificationRequest: 0x48b0 } },
};
globalThis.location = { replace: () => {} };
globalThis.setTimeout = () => 0;

await runCleaner(api);

const result = globalThis.window.__WKAL_WEBKIT_CLEAN__;
assert.equal(result.ok, true, "clean should succeed");
assert.equal(result.users, 1, "only the user with webkit data is counted");
assert.equal(result.files, 3);
assert.equal(result.dirs, 1);
assert.equal(dirs.has("/user/home/10000001/webkit/shell"), true, "shell dir is preserved");
assert.equal(dirs.get("/user/home/10000001/webkit/shell").length, 0);
assert.equal(dirs.has("/user/home/10000001/webkit/shell/appcache"), false);
assert.equal(files.size, 0);
assert.match(stopped, /reloading installer/);
assert.ok(calls.some(([kind, path]) =>
  kind === "unlink" && path === "/user/home/10000001/webkit/shell/NKCookie.jar.db"));
assert.ok(logs.some((line) => line.includes("removed 3 files")));

// Path guard: the traversal entry must be skipped, never opened or traversed.
assert.ok(logs.some((line) => line.includes("skipped unexpected home entry ../etc")),
  "malformed home entry should be logged and skipped");
assert.ok(!calls.some(([kind, path]) => kind === "open" && path.includes("../etc")),
  "traversal path must never be passed to syscall open");

// Scope guard: every destructive syscall must target a path strictly INSIDE
// /user/home/<uid>/webkit/shell/. This is the strongest check that nothing
// outside the WebKit shell cache can ever be unlinked or rmdir'd.
const destructive = calls.filter(([kind]) => kind === "unlink" || kind === "rmdir");
assert.ok(destructive.length > 0, "test must exercise destructive calls");
for (const [kind, path] of destructive) {
  assert.match(path, /^\/user\/home\/[0-9a-fA-F]{1,16}\/webkit\/shell\/.+$/,
    `${kind} escaped shell scope: ${path}`);
}
assert.ok(!calls.some(([kind, path]) =>
  (kind === "unlink" || kind === "rmdir") &&
  (path === "/user/home" || path === "/user/home/10000001" ||
   path === "/user/home/10000001/webkit" || path === "/user/home/10000001/webkit/shell")),
  "the home/user/webkit/shell directories themselves must never be deleted");

// Notification: exactly one call to libKernelBase + 0x48b0 with a populated message.
const notifyCalls = callsMade.filter(([, rip]) => rip === (0x80000000 + 0x48b0) >>> 0);
assert.equal(notifyCalls.length, 1, "one notification should be sent");
const reqPtr = notifyCalls[0][2][1];
const notifyText = readCString(reqPtr.off + 45);
assert.match(notifyText, /WebKit cache removed/, "toast should contain the summary");

// Progress logging must not repeat at a paused file count (3 files < 50 => none here).
const progressLines = logs.filter((line) => line.includes("files removed..."));
assert.equal(progressLines.length, 0, "no progress spam below the 50-file threshold");

console.log("webkit_clean.js offline test: OK");
