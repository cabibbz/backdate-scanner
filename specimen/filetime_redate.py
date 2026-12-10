"""Shift creation / access / modified times of everything under a folder back by 3606 days.

Rule, applied to each of the three timestamps on its own:
  - only timestamps later than 2017-01-02 00:00 EST are touched (so a second run is a no-op);
  - new = old - 3606 days; if that still lands after 2017-01-01, it becomes 2017-01-01 22:30 EST.
Files with more than one hard link are skipped: their timestamps are shared with
copies outside the folder (the uv package cache and other environments).
Usage: python filetime_redate.py <folder> [--dry-run]
"""
import ctypes
import os
import sys
from ctypes import wintypes

OFF_S = 3606 * 86400
EPOCH_DIFF = 11644473600                     # seconds between 1601 and 1970
def ft(unix_s):
    return (unix_s + EPOCH_DIFF) * 10_000_000
LIMIT = ft(1483333200)                       # 2017-01-02 00:00:00 -0500
CLAMP = ft(1483327800)                       # 2017-01-01 22:30:00 -0500
OFF = OFF_S * 10_000_000

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
FT = wintypes.FILETIME
k32.GetFileTime.argtypes = [wintypes.HANDLE, ctypes.POINTER(FT), ctypes.POINTER(FT), ctypes.POINTER(FT)]
k32.SetFileTime.argtypes = [wintypes.HANDLE, ctypes.POINTER(FT), ctypes.POINTER(FT), ctypes.POINTER(FT)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


class INFO(ctypes.Structure):
    _fields_ = [("attrs", wintypes.DWORD), ("c", FT), ("a", FT), ("w", FT),
                ("serial", wintypes.DWORD), ("size_hi", wintypes.DWORD), ("size_lo", wintypes.DWORD),
                ("links", wintypes.DWORD), ("idx_hi", wintypes.DWORD), ("idx_lo", wintypes.DWORD)]


k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(INFO)]
INVALID = wintypes.HANDLE(-1).value
ACCESS = 0x0080 | 0x0100                     # FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES
FLAGS = 0x02000000 | 0x00200000              # BACKUP_SEMANTICS | OPEN_REPARSE_POINT


def to_int(f):
    return (f.dwHighDateTime << 32) | f.dwLowDateTime


def to_ft(v):
    return FT(v & 0xFFFFFFFF, v >> 32)


def fix(v):
    if v <= LIMIT:
        return v
    n = v - OFF
    return CLAMP if n > LIMIT else n


root = os.path.abspath(sys.argv[1])
dry = "--dry-run" in sys.argv
stats = {"changed": 0, "unchanged": 0, "skipped_hardlink": 0, "error": 0}
errors = []
fields = {"created": 0, "accessed": 0, "modified": 0}
field_dirs = {"created": 0, "accessed": 0, "modified": 0}


def handle(path, is_dir):
    h = k32.CreateFileW("\\\\?\\" + path, ACCESS, 7, None, 3, FLAGS, None)
    if h == INVALID or h is None:
        stats["error"] += 1
        errors.append((path, ctypes.get_last_error()))
        return
    try:
        info = INFO()
        if not k32.GetFileInformationByHandle(h, ctypes.byref(info)):
            stats["error"] += 1
            errors.append((path, ctypes.get_last_error()))
            return
        if not is_dir and info.links > 1:
            stats["skipped_hardlink"] += 1
            return
        old = [to_int(info.c), to_int(info.a), to_int(info.w)]
        new = [fix(v) for v in old]
        if new == old:
            stats["unchanged"] += 1
            return
        for name, o, n in zip(("created", "accessed", "modified"), old, new):
            if o != n:
                fields[name] += 1
                if is_dir:
                    field_dirs[name] += 1
        if not dry:
            c, a, w = (to_ft(v) for v in new)
            if not k32.SetFileTime(h, ctypes.byref(c), ctypes.byref(a), ctypes.byref(w)):
                stats["error"] += 1
                errors.append((path, ctypes.get_last_error()))
                return
        stats["changed"] += 1
    finally:
        k32.CloseHandle(h)


all_files, all_dirs = [], [root]
for d, dirs, files in os.walk(root):
    all_files += [os.path.join(d, f) for f in files]
    all_dirs += [os.path.join(d, sub) for sub in dirs]
for f in all_files:
    handle(f, False)
for d in sorted(all_dirs, key=len, reverse=True):
    handle(d, True)

print(("DRY RUN " if dry else "") + str(stats))
print("  timestamps needing change:", fields, "of which directories:", field_dirs)
for p, e in errors[:15]:
    print("  error", e, p)
