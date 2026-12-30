"""Keeps the rules of truth out of reach of whatever is being judged by them.

Two independent guards:
  1. truth.lock holds a hash of every file that defines or checks correctness and speed. A run
     refuses to start when they differ, and is void when one changes under it. A person accepts
     a change with "referee.py approve", which first makes the tools prove that they still catch
     known bugs.
  2. The planner command runs under Landlock, a restriction of the Linux kernel that also binds
     every process it starts. The whole project folder is out of its reach, for reading too, so
     it can neither edit the rules nor look up the held-out workloads.
"""
import ctypes, hashlib, json, os, stat, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "truth.lock"
FILES = ["*.py", "harness.h", "trace.c", "controls/**/*", "goals/*/contract.py", "goals/*/goal.md",
         "goals/*/*.c", "goals/*/refs/**/*"]

def hashes():
    out = {}
    for pattern in FILES:
        for p in ROOT.glob(pattern):
            rel = p.relative_to(ROOT)
            if p.is_file() and not {"__pycache__", "target"} & set(rel.parts):
                out[str(rel)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return dict(sorted(out.items()))

def changes(old, new):
    return [f"{'added' if f not in old else 'removed' if f not in new else 'changed'}: {f}"
            for f in sorted(old.keys() | new.keys()) if old.get(f) != new.get(f)]

def locked():
    return json.loads(LOCK.read_text()) if LOCK.exists() else {}

# ---- Landlock. It only knows how to allow, so everything outside the project is allowed piece by piece.
LIBC = ctypes.CDLL(None, use_errno=True)
CREATE, ADD, RESTRICT = 444, 445, 446                  # the same numbers on x86-64 and arm64
ON_FILES = 1 << 0 | 1 << 1 | 1 << 2 | 1 << 14 | 1 << 15   # execute, write, read, truncate, device control

def abi():
    return max(0, LIBC.syscall(CREATE, None, ctypes.c_size_t(0), 1))

def confine(secret):
    """From here on this process and its children cannot open, list or change anything in `secret`."""
    v = abi()
    if v < 3: raise OSError("this kernel has no Landlock version 3 (Linux 6.2) or newer")
    every = (1 << (16 if v >= 5 else 15)) - 1
    attr = (ctypes.c_uint64 * 3)(every, 0, 2 if v >= 6 else 0)      # 2: no signals to processes outside
    fd = LIBC.syscall(CREATE, attr, ctypes.c_size_t(24 if v >= 6 else 16 if v >= 4 else 8), 0)
    if fd < 0: raise OSError(ctypes.get_errno(), "cannot create the restriction")
    class Rule(ctypes.Structure):
        _pack_ = 1; _fields_ = [("allowed", ctypes.c_uint64), ("fd", ctypes.c_int32)]
    secret = Path(secret).resolve()
    for parent in secret.parents:
        for child in parent.iterdir():
            if child == secret or child in secret.parents: continue
            try: p = os.open(child, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError: continue
            mode = os.fstat(p).st_mode
            if not stat.S_ISLNK(mode):                # a link counts as the place it points to
                rule = Rule(every if stat.S_ISDIR(mode) else every & ON_FILES, p)
                LIBC.syscall(ADD, fd, 1, ctypes.byref(rule), 0)      # a failure only means less access
            os.close(p)
    if LIBC.prctl(38, 1, 0, 0, 0) or LIBC.syscall(RESTRICT, fd, 0):   # 38: no new privileges, so no sudo
        raise OSError(ctypes.get_errno(), "cannot apply the restriction")
    os.close(fd)

if __name__ == "__main__":                              # lock.py SECRET_DIR COMMAND: run it confined
    confine(sys.argv[1]); os.execvp("sh", ["sh", "-c", sys.argv[2]])
