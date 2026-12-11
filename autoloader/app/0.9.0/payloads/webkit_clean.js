// PS5 WebKit data cleaner for the ESP32 WebKit Autoloader.
//
// Port of itsPLK/ps5-webkit-autoloader's installer_clear_webkit_data() to the
// browser-side ROP runtime. It removes the on-disk AppCache / cookies / local
// storage kept under /user/home/<uid>/webkit/shell. The ESP32 cannot touch the
// PS5 filesystem itself, so this payload runs after the WebKit exploit has
// granted native syscall access, then reopens the installer page to re-cache.

const SYS_OPEN = 0x005;
const SYS_CLOSE = 0x006;
const SYS_UNLINK = 0x00a;
const SYS_RMDIR = 0x089;
const SYS_GETDIRENTRIES = 0x0c4;
const SYS_GETDENTS = 0x110;

const O_RDONLY = 0;
const DT_DIR = 2;
const HOME_BASE = "/user/home";
const SHELL_SUFFIX = "/webkit/shell";
const USER_DIR_RE = /^[0-9a-fA-F]{1,16}$/;

// sceKernelSendNotificationRequest(0, req, sizeof(req), 0). The request is a
// 45-byte unused header followed by a NUL-terminated message. Offsets for every
// supported firmware live in window.SYMBOLS.libkernel; a missing symbol or a
// failed call is non-fatal, so clearing never depends on the toast working.
const NOTIFY_HEADER = 45;
const NOTIFY_MESSAGE = 3075;
const NOTIFY_SIZE = NOTIFY_HEADER + NOTIFY_MESSAGE;

async function notifyUser(api, message) {
  try {
    const symbols = (typeof window !== "undefined" && window.SYMBOLS) || {};
    const offsets = symbols.libkernel || {};
    const offset = offsets.sceKernelSendNotificationRequest;
    const base = api.libKernelBase;
    if (!offset || !base || typeof api.chain !== "object" || typeof api.chain.call !== "function") {
      return false;
    }
    const req = api.p.malloc(NOTIFY_SIZE, 1);
    for (let i = 0; i < NOTIFY_SIZE; i++) api.p.write1(req.add32(i), 0);
    const text = String(message).slice(0, NOTIFY_MESSAGE - 1);
    for (let i = 0; i < text.length; i++) {
      api.p.write1(req.add32(NOTIFY_HEADER + i), text.charCodeAt(i) & 0xff);
    }
    await api.chain.call(base.add32(offset), api.toI64(0), req,
                         api.toI64(NOTIFY_SIZE), api.toI64(0));
    return true;
  } catch (error) {
    return false;
  }
}

// Internal PS5 partitions use 64 KiB blocks; getdents rejects smaller buffers.
const DIR_CHUNK = 0x10000;
const DIRBASE_OFFSET = 0x10000;
const PATH_OFFSET = 0x10800;
const ARENA_SIZE = 0x11000;
const MAX_DEPTH = 16;

function writePath(api, pathPtr, path) {
  if (path.length >= 0x700) throw new Error("Path too long: " + path);
  for (let i = 0; i < path.length; i++) {
    api.p.write1(pathPtr.add32(i), path.charCodeAt(i) & 0xff);
  }
  api.p.write1(pathPtr.add32(path.length), 0);
}

async function listDirectory(api, arena, path, pathPtr) {
  writePath(api, pathPtr, path);
  const fd = await api.chain.syscall(SYS_OPEN, pathPtr, O_RDONLY);
  if (api.isFailure(fd)) return null;

  const dirbase = arena.add32(DIRBASE_OFFSET);
  api.p.write4(dirbase, 0);
  api.p.write4(dirbase.add32(4), 0);

  const entries = [];
  let useGetdirentries = false;

  try {
    for (;;) {
      let result;
      if (!useGetdirentries) {
        result = await api.chain.syscall(SYS_GETDENTS, fd, arena, DIR_CHUNK);
        if (api.isFailure(result)) useGetdirentries = true;
      }
      if (useGetdirentries) {
        result = await api.chain.syscall(SYS_GETDIRENTRIES, fd, arena, DIR_CHUNK, dirbase);
      }
      if (api.isFailure(result)) break;

      const count = result.low >>> 0;
      if (count === 0) break;

      let cursor = 0;
      while (cursor < count) {
        if (count - cursor < 8) break;
        const entry = arena.add32(cursor);
        const reclen = api.p.read2(entry.add32(4));
        const type = api.p.read1(entry.add32(6));
        const namelen = api.p.read1(entry.add32(7));
        if (reclen < 8 || reclen > count - cursor || namelen > reclen - 8) break;

        let name = "";
        for (let i = 0; i < namelen; i++) {
          name += String.fromCharCode(api.p.read1(entry.add32(8 + i)));
        }
        cursor += reclen;
        if (name === "." || name === "..") continue;
        entries.push({ name, type });
      }
    }
  } finally {
    await api.chain.syscall(SYS_CLOSE, fd);
  }

  return entries;
}

async function unlinkPath(api, pathPtr, path, stats) {
  writePath(api, pathPtr, path);
  const result = await api.chain.syscall(SYS_UNLINK, pathPtr);
  if (api.isFailure(result)) return false;
  stats.files++;
  return true;
}

async function rmdirPath(api, pathPtr, path, stats) {
  writePath(api, pathPtr, path);
  const result = await api.chain.syscall(SYS_RMDIR, pathPtr);
  if (api.isFailure(result)) return false;
  stats.dirs++;
  return true;
}

async function clearDirectory(api, arena, pathPtr, path, stats, depth, reportProgress) {
  if (depth > MAX_DEPTH) {
    stats.errors.push("Directory nesting too deep: " + path);
    return false;
  }

  const entries = await listDirectory(api, arena, path, pathPtr);
  if (entries === null) {
    stats.errors.push("Cannot open directory: " + path);
    return false;
  }

  let ok = true;
  for (const entry of entries) {
    const child = path + "/" + entry.name;

    if (entry.type === DT_DIR) {
      if (!(await clearDirectory(api, arena, pathPtr, child, stats, depth + 1, reportProgress))) ok = false;
      if (!(await rmdirPath(api, pathPtr, child, stats))) {
        stats.errors.push("Cannot remove directory: " + child);
        ok = false;
      }
    } else if (await unlinkPath(api, pathPtr, child, stats)) {
      // Deleted as a regular file.
    } else {
      // Some PS5 filesystems report DT_UNKNOWN; retry as a directory before
      // declaring the entry undeletable.
      const nested = await listDirectory(api, arena, child, pathPtr);
      if (nested !== null) {
        if (!(await clearDirectory(api, arena, pathPtr, child, stats, depth + 1, reportProgress))) ok = false;
        if (!(await rmdirPath(api, pathPtr, child, stats))) {
          stats.errors.push("Cannot remove directory: " + child);
          ok = false;
        }
      } else {
        stats.errors.push("Cannot delete file: " + child);
        ok = false;
      }
    }

    await reportProgress();
  }
  return ok;
}

return async function (api) {
  await api.log("[*] WebKit data clean: enumerating " + HOME_BASE, "info");

  const arena = api.p.malloc(ARENA_SIZE, 1);
  const pathPtr = arena.add32(PATH_OFFSET);
  const stats = { users: 0, files: 0, dirs: 0, errors: [] };

  const homes = await listDirectory(api, arena, HOME_BASE, pathPtr);
  if (homes === null) throw new Error("Could not enumerate " + HOME_BASE);

  // Only report progress when the count has actually crossed another multiple
  // of 50; the old `files % 50` check spammed the log whenever the count paused.
  let nextReport = 50;
  const reportProgress = async () => {
    if (stats.files >= nextReport) {
      await api.log(`[*] WebKit data clean: ${stats.files} files removed...`, "info");
      while (nextReport <= stats.files) nextReport += 50;
    }
  };

  for (const home of homes) {
    if (home.type !== 0 && home.type !== DT_DIR) continue;
    // Reject anything that is not a plain PS5 user-id directory. A malformed
    // name (path separators, traversal) must never be appended to HOME_BASE.
    if (!USER_DIR_RE.test(home.name)) {
      await api.log(`[!] WebKit data clean: skipped unexpected home entry ${home.name}`, "warn");
      continue;
    }
    const target = HOME_BASE + "/" + home.name + SHELL_SUFFIX;

    // A missing webkit/shell directory simply means this user has no data to
    // clear; that is a successful no-op, just like the upstream installer.
    const shell = await listDirectory(api, arena, target, pathPtr);
    if (shell === null) continue;

    stats.users++;
    await api.log(`[+] WebKit data clean: clearing ${target}`, "success");
    await clearDirectory(api, arena, pathPtr, target, stats, 0, reportProgress);
  }

  const ok = stats.errors.length === 0;
  const result = {
    done: true,
    ok,
    users: stats.users,
    files: stats.files,
    dirs: stats.dirs,
    errors: stats.errors,
  };
  if (typeof window !== "undefined") window.__WKAL_WEBKIT_CLEAN__ = result;

  if (ok) {
    await api.log(
      `[+] WebKit data clean: removed ${stats.files} files and ${stats.dirs} directories ` +
      `for ${stats.users} user(s).`, "success");
  } else {
    await api.log(
      `[!] WebKit data clean completed with ${stats.errors.length} error(s); ` +
      `check the log above.`, "warn");
    stats.errors.slice(0, 10).forEach((message) => api.log("    " + message, "warn"));
  }

  // Best-effort on-screen toast, matching the two native cache-remover tools.
  // Never let a missing symbol or a rejected notification undo a successful clean.
  const summary = ok
    ? `WebKit cache removed\n${stats.files} files, ${stats.users} user(s).`
    : `WebKit cache clean had ${stats.errors.length} error(s)\nSee installer log.`;
  await notifyUser(api, summary);

  if (typeof api.stopQueue === "function") {
    api.stopQueue(ok ? "WebKit data cleaned; reloading installer" : "WebKit data clean had errors");
  }

  const args = Array.isArray(api.args) ? api.args : [];
  if (!args.includes("noreload") && typeof location !== "undefined") {
    // Reload the stable installer URL. A query string with a fresh nonce would
    // make AppCache treat every visit as a new page and cache a second full
    // copy under webkit/shell, doubling the on-disk cache size. Use "/" so the
    // same cache entry is reused.
    setTimeout(() => {
      location.replace("/");
    }, 2000);
  }
};
