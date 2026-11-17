"""What /proc/<pid>/exe and /proc/<pid>/cmdline say on Linux, asked of the macOS kernel.

`app/manager.py` kills a recorded tool group only when its leader still resolves to one of the
run's tools, and reads that from procfs. macOS has none, so these two answer the same questions
through libproc and sysctl. Both answer None whenever the kernel will not say — a pid that is gone,
a zombie, a process that is not ours to inspect — which the caller reads as "not a scan tool; not
killed". `ctypes` is imported inside the calls: this module is imported on macOS only, and a
Linux Python built without `_ctypes` must still be able to import everything around it."""
import os
import sys

PROC_PIDPATHINFO_MAXSIZE = 4096                            # <sys/proc_info.h>: 4 * MAXPATHLEN
CTL_KERN, KERN_PROCARGS2 = 1, 49                           # <sys/sysctl.h>
ARGC_BYTES = 4                                             # kern.procargs2 opens with a C int


def proc_exe(pid: int) -> str | None:
    """proc_pidpath(3): the path of the file that pid is executing, resolved the way
    /proc/<pid>/exe is; None when the kernel names no path for it."""
    import ctypes
    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        buf = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
        if libproc.proc_pidpath(ctypes.c_int(pid), buf, ctypes.c_uint32(len(buf))) <= 0:
            return None
    except (OSError, AttributeError):
        return None
    return os.path.realpath(os.fsdecode(buf.value))


def proc_argv(pid: int) -> list[str] | None:
    """sysctl kern.procargs2 for that pid, read as its argv; None when the kernel refuses."""
    import ctypes
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, pid)
        size = ctypes.c_size_t(0)
        if libc.sysctl(mib, 3, None, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
            return None
    except (OSError, AttributeError):
        return None
    return parse_procargs2(buf.raw[:size.value])


def parse_procargs2(raw: bytes) -> list[str] | None:
    """A kern.procargs2 buffer -> argv: an int argc, the exec path, NUL padding, then the argv
    strings NUL-separated. The environment follows them in the same buffer and is never read: only
    the first argc strings are taken. A buffer too short to hold a count names no argv."""
    if len(raw) < ARGC_BYTES:
        return None
    argc = int.from_bytes(raw[:ARGC_BYTES], sys.byteorder)
    _exec_path, _, rest = raw[ARGC_BYTES:].partition(b"\x00")
    parts = rest.lstrip(b"\x00").split(b"\x00")[:argc]
    return [part.decode("utf-8", "replace") for part in parts] or None
