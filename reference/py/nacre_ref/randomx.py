"""Light RandomX v2 bindings for the pinned nacre-randomx cdylib."""

import ctypes
import os
from pathlib import Path
import sys
import threading
import weakref


# Cargo's cdylib name: Windows has no "lib" prefix and a .dll suffix.
_NAME = {"darwin": "libnacre_randomx.dylib", "win32": "nacre_randomx.dll"}.get(sys.platform, "libnacre_randomx.so")
DEFAULT_LIBRARY = Path(__file__).resolve().parents[3] / "target" / "debug" / _NAME


class RandomXError(RuntimeError):
    """Local engine failure. The call yielded no work verdict."""


def _library(path):
    path = path if path is not None else os.environ.get("NACRE_RANDOMX_LIB", DEFAULT_LIBRARY)
    lib = ctypes.CDLL(os.fspath(path))
    lib.nacre_randomx_light_create.argtypes = [ctypes.c_char_p]
    lib.nacre_randomx_light_create.restype = ctypes.c_void_p
    lib.nacre_randomx_light_hash.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_ubyte),
    ]
    lib.nacre_randomx_light_hash.restype = ctypes.c_int
    lib.nacre_randomx_light_destroy.argtypes = [ctypes.c_void_p]
    lib.nacre_randomx_light_destroy.restype = None
    return lib


class LightVm:
    """Own a reference cache and light VM for one raw 32-byte key.

    Invoke this object from its creating thread. Use it as a context manager
    to release the VM and its 256 MiB cache when finished.
    """

    def __init__(self, key: bytes, library_path=None):
        if not isinstance(key, bytes):
            raise TypeError("RandomX key must be bytes")
        if len(key) != 32:
            raise ValueError("RandomX key must contain exactly 32 bytes")
        self._owner = threading.current_thread()
        self._lib = _library(library_path)
        self._handle = self._lib.nacre_randomx_light_create(key)
        if self._handle is None:
            raise RandomXError("RandomX cache or light VM creation failed")
        try:
            self._release = weakref.finalize(
                self, self._lib.nacre_randomx_light_destroy, self._handle,
            )
        except BaseException:
            self._lib.nacre_randomx_light_destroy(self._handle)
            raise

    def _check_thread(self):
        if threading.current_thread() is not self._owner:
            raise RuntimeError("RandomX VM belongs to its creating thread")

    def hash(self, data: bytes) -> bytes:
        self._check_thread()
        if not self._release.alive:
            raise RuntimeError("RandomX VM is closed")
        if not isinstance(data, bytes):
            raise TypeError("RandomX input must be bytes")
        output = (ctypes.c_ubyte * 32)()
        if self._lib.nacre_randomx_light_hash(self._handle, data, len(data), output) != 0:
            raise RandomXError("RandomX hash failed")
        return bytes(output)

    def close(self):
        self._check_thread()
        self._release()

    def __enter__(self):
        return self

    def __exit__(self, _type, _value, _traceback):
        self.close()
