// Adapted from intercom-gator/packages/net/src/private-file.js for Bare.
import process from 'bare-process';
import fs from 'bare-fs';
import { basename, dirname, resolve } from 'bare-path';

// libuv reports all Windows reparse points as links in directory entries. Its
// lstat treats some reparse tags (e.g. cloud files) as ordinary files.
export function windowsLstat(file) {
  file = resolve(file);
  const stat = fs.lstatSync(file);
  if (stat.isSymbolicLink()) throw new Error('Expected a plain file or directory without reparse points');
  if (file === dirname(file)) return stat;
  const name = basename(file).toLowerCase();
  const dir = fs.opendirSync(dirname(file));
  try {
    let found = false;
    for (let entry; (entry = dir.readSync());) {
      if (entry.name.toLowerCase() !== name) continue;
      if (entry.isSymbolicLink() || (!entry.isFile() && !entry.isDirectory())) {
        throw new Error('Expected a plain file or directory without reparse points');
      }
      found = true;
    }
    if (!found) {
      fs.lstatSync(file); // Preserve ENOENT when a lock was released during inspection.
      throw new Error('File changed during inspection');
    }
  } finally { dir.closeSync(); }
  return stat;
}

/** Check the directory entry. Native initialization owns ACL validation and the directory pin. */
export function windowsDirectory(dir) {
  const stat = windowsLstat(dir);
  if (!stat.isDirectory()) throw new Error('Expected a data directory');
  return stat;
}

/** Create missing directories beneath a checked parent, tolerating a concurrent creator. */
export function ensureWindowsDirectory(dir) {
  let stat = null;
  try { stat = windowsLstat(dir); }
  catch (error) {
    if (error.code !== 'ENOENT' || dir === dirname(dir)) throw error;
  }
  if (stat) {
    // Like mkdir on POSIX, a non-directory in the way is EEXIST.
    if (!stat.isDirectory()) throw Object.assign(new Error('EEXIST: not a directory: ' + dir), { code: 'EEXIST' });
    return stat;
  }
  ensureWindowsDirectory(dirname(dir));
  try { fs.mkdirSync(dir, { mode: 0o700 }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  return windowsDirectory(dir);
}

/** Open a local credential for reading. Callers check size/mode and read through the returned descriptor. */
export function openPrivateRead(file, platform = process.platform) {
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  if (platform !== 'win32') return fs.openSync(file, O_RDONLY | (O_NOFOLLOW ?? 0) | (O_NONBLOCK ?? 0));
  // The Windows supervisor validates the exact native identities and
  // pins the credential files and their ancestors for the child's lifetime.
  // Bare exposes numeric dev/ino fields, so use only type and link metadata.
  windowsDirectory(dirname(file));
  const before = windowsLstat(file);
  if (!before.isFile() || before.nlink !== 1) throw new Error('Expected a single-link regular file');
  const fd = fs.openSync(file, O_RDONLY);
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1) throw new Error('Expected a single-link regular file');
    return fd;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}
