#!/usr/bin/env python3
"""Audit the native images and imports of the two runtime fixture processes on Windows."""

import argparse
import ctypes
from ctypes import wintypes
from functools import cached_property
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

# PE table reader adapted from the native object audit in ci/verify-windows.py.
class PE:
    def __init__(self, path):
        self.data = path.read_bytes()
        if self.data[:2] != b"MZ":
            raise ValueError("missing DOS signature")
        pe, = self.unpack("I", 0x3c)
        if self.data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("missing PE signature")
        self.machine, count = self.unpack("HH", pe + 4)
        optional_size, = self.unpack("H", pe + 20)
        optional = pe + 24
        if self.unpack("H", optional) != (0x20b,) or optional_size < 112:
            raise ValueError("expected a PE32+ optional header")
        self.base, = self.unpack("Q", optional + 24)
        self.header_size, = self.unpack("I", optional + 60)
        directories, = self.unpack("I", optional + 108)
        self.directories = [
            self.unpack("II", optional + 112 + index * 8)
            for index in range(min(directories, (optional_size - 112) // 8))
        ]
        self.sections = [
            self.unpack("IIII", optional + optional_size + index * 40 + 8)
            for index in range(count)
        ]

    def unpack(self, form, offset):
        return struct.unpack_from("<" + form, self.data, offset)

    def offset(self, rva):
        if 0 < rva < self.header_size:
            return rva
        for _, base, raw_size, raw_at in self.sections:
            if base <= rva < base + raw_size:
                return raw_at + rva - base
        raise ValueError(f"unmapped RVA {rva:#x}")

    def directory(self, index):
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def string(self, rva):
        start = self.offset(rva)
        end = self.data.index(0, start)
        return self.data[start:end].decode("ascii")

    def imports(self, delay=False):
        table, size = self.directory(13 if delay else 1)
        if not table:
            return []
        at = self.offset(table)
        form = "8I" if delay else "5I"
        width = struct.calcsize("<" + form)
        names = []
        for offset in range(at, at + size - width + 1, width):
            desc = self.unpack(form, offset)
            if not any(desc):
                return sorted(names, key=lambda pair: pair[0].casefold())
            name, thunk, iat = ((desc[1], desc[4] or desc[3], desc[3]) if delay
                                else (desc[3], desc[0] or desc[4], desc[4]))
            base = self.base if delay and not (desc[0] & 1) else 0
            dll = self.string(name - base)
            symbols = []
            offset = self.offset(thunk - base)
            while True:
                ordinal_flag = 1 << 63
                entry, = self.unpack("Q", offset)
                if not entry:
                    break
                symbol = f"#{entry & 0xFFFF}" if entry & ordinal_flag else self.string(entry - base + 2)
                symbols.append((symbol, iat - base + len(symbols) * 8))
                offset += 8
            names.append((dll, symbols))
        raise ValueError("unterminated import table")

    @cached_property
    def exports(self):
        table, size = self.directory(0)
        if not table:
            return {}
        at = self.offset(table)
        ordinal_base, functions, names, function_table, name_table, ordinal_table = self.unpack("6I", at + 16)
        # A forwarder points to a string inside the export directory.
        exports = {}
        for index in range(functions):
            rva, = self.unpack("I", self.offset(function_table) + index * 4)
            if rva:
                exports[f"#{ordinal_base + index}"] = self.string(rva) if table <= rva < table + size else None
        for index in range(names):
            name, = self.unpack("I", self.offset(name_table) + index * 4)
            ordinal, = self.unpack("H", self.offset(ordinal_table) + index * 2)
            exports[self.string(name)] = exports[f"#{ordinal_base + ordinal}"]
        return exports


class ModuleInfo(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("size", wintypes.DWORD), ("entry", ctypes.c_void_p)]


class ProcessImages:
    def __init__(self, process):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.handle = wintypes.HANDLE(int(process._handle))
        self.enumerate = kernel.K32EnumProcessModules
        self.enumerate.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE),
                                   wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        self.module_name = kernel.K32GetModuleFileNameExW
        self.module_name.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
        self.module_info = kernel.K32GetModuleInformation
        self.module_info.argtypes = [wintypes.HANDLE, wintypes.HMODULE, ctypes.POINTER(ModuleInfo), wintypes.DWORD]
        self.read = kernel.ReadProcessMemory
        self.read.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                              ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        self.modules = self.snapshot()

    def snapshot(self):
        needed = wintypes.DWORD()
        modules = (wintypes.HMODULE * 128)()
        while True:
            if not self.enumerate(self.handle, modules, ctypes.sizeof(modules), ctypes.byref(needed)):
                raise ctypes.WinError(ctypes.get_last_error())
            if needed.value <= ctypes.sizeof(modules):
                break
            modules = (wintypes.HMODULE * (needed.value // ctypes.sizeof(wintypes.HMODULE)))()
        paths = []
        for module in modules[:needed.value // ctypes.sizeof(wintypes.HMODULE)]:
            info = ModuleInfo()
            buffer = ctypes.create_unicode_buffer(32768)
            length = self.module_name(self.handle, module, buffer, len(buffer))
            if not 0 < length < len(buffer) or not self.module_info(
                self.handle, module, ctypes.byref(info), ctypes.sizeof(info)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            paths.append((Path(buffer.value).resolve(), info.base, info.size))
        return paths

    def address(self, location):
        address = ctypes.c_uint64()
        if not self.read(self.handle, location, ctypes.byref(address), ctypes.sizeof(address), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return address.value

    def owner(self, address):
        return next((path for path, base, size in self.modules if base <= address < base + size), None)


def resolve_export(images, dll, symbol):
    seen = set()
    while (dll.casefold(), symbol) not in seen:
        seen.add((dll.casefold(), symbol))
        candidates = [path for path in images if path.name.casefold() == dll.casefold()]
        if len(candidates) != 1:
            raise ValueError(f"{dll}!{symbol}: observed {len(candidates)} matching loaded images")
        provider = candidates[0]
        exports = images[provider].exports
        if symbol not in exports:
            raise ValueError(f"{provider}: missing export {symbol}")
        forwarder = exports[symbol]
        if forwarder is None:
            return provider
        dll, symbol = forwarder.rsplit(".", 1)
        if not dll.lower().endswith((".dll", ".exe")):
            dll += ".dll"
    raise ValueError(f"export forwarder cycle at {dll}!{symbol}")


def audit_images(process, executable, runtime):
    snapshot = ProcessImages(process)
    observed = {}
    for path, _, _ in snapshot.modules:
        if path in observed:
            raise ValueError(f"duplicate loaded image {path}")
        observed[path] = PE(path)
    rows = []
    for path, base, _ in snapshot.modules:
        pe = observed[path]
        row = dict(path=str(path), machine=pe.machine)
        if path == executable or path.suffix.lower() in (".node", ".bare") or path.name.lower() == "bare.dll":
            if path.suffix == ".bare" and "bare_register_module_v0" not in pe.exports:
                raise ValueError(f"{path}: missing Bare ABI registration")
            if path.suffix == ".node" and "napi_register_module_v1" not in pe.exports:
                raise ValueError(f"{path}: missing Node ABI registration")
            imports, delayed = pe.imports(), pe.imports(delay=True)
            row["import_count"] = sum(len(entries) for _, entries in imports + delayed)
            resolved = []
            for dll, entries in imports:
                for symbol, rva in entries:
                    provider = snapshot.owner(snapshot.address(base + rva))
                    if provider is None:
                        raise ValueError(f"{runtime} {path}: unresolved IAT slot for {dll}!{symbol}")
                    resolved.append(["iat", dll, symbol, rva, str(provider)])
            for dll, entries in delayed:
                for symbol, rva in entries:
                    # An unused delay thunk can still point at its caller. Check
                    # the export (and any forwarding) in this process's images.
                    provider = resolve_export(observed, dll, symbol)
                    resolved.append(["delay-export", dll, symbol, rva, str(provider)])
            row["imports"] = resolved
        rows.append(row)
    return rows


def run_runtime(executable, runtime, results):
    name = runtime.lower()
    stdout = results / f"{name}-loader-output.log"
    stderr = results / f"{name}-loader-error.log"
    script = Path("sidecar/test/runtime.test.js").resolve()
    executable = executable.resolve()
    with stdout.open("wb") as out, stderr.open("wb") as err:
        process = subprocess.Popen([executable, script, "--audit", "--hold"], stdout=out, stderr=err)
        try:
            deadline = time.monotonic() + 30
            while process.poll() is None and time.monotonic() < deadline:
                # The child can still be writing the latest line.
                lines = stdout.read_bytes().decode("utf-8", errors="replace").split("\n")[:-1]
                reports = [line for line in lines if line.startswith("{")]
                if reports and (runtime == "Node" or lines[-1].strip() == "runtime floor tests passed 17"):
                    if len(reports) != 1:
                        raise ValueError(f"{runtime}: expected one live audit report, observed {len(reports)}")
                    report = json.loads(reports[0])
                    if report["runtime"] != runtime or report["pid"] != process.pid:
                        raise ValueError(f"{runtime}: unexpected child audit identity {report}")
                    images = audit_images(process, executable, runtime)
                    if process.poll() is not None:
                        raise ValueError(f"{runtime}: audit child exited during image collection")
                    (results / f"{name}-loader.json").write_text(json.dumps({
                        "runtime": runtime, "pid": process.pid, "image_count": len(images), "images": images,
                    }, indent=2) + "\n", encoding="utf-8")
                    print(f"{runtime} PID {process.pid}: audited {len(images)} live images")
                    return
                time.sleep(0.05)
            raise ValueError(f"{runtime}: no complete live audit report, exit={process.poll()} (see {stdout.name} and {stderr.name})")
        finally:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", choices=("Bare", "Node"))
    parser.add_argument("executable", type=Path)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    try:
        run_runtime(args.executable, args.runtime, args.results)
    except (OSError, ValueError, KeyError, struct.error) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
