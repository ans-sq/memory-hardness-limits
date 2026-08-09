"""
common.py -- shared measurement harness for the password-hashing study (v2).

Four password-storage constructions exposed behind one uniform interface:

    * hashchain : PBKDF2-HMAC-SHA256  (CPU-bound *iterated hash chain* baseline)
    * bcrypt    : Provos-Maziere's adaptive Blowfish hash
    * scrypt    : Percival's sequential memory-hard function (RFC 7914)
    * argon2id  : hybrid memory-hard function, PHC winner (RFC 9106)

    raw = SCHEMES[name](password: bytes, salt: bytes, params: dict) -> bytes

so calibration / cost-model code can treat the four interchangeably.

v2 changes vs the archived v1 harness:
    * OWASP_PARAMS: the current (2024-25) OWASP / RFC-9106 recommended operating
      points, used both as an "as-deployed" benchmark and as anchors. NB Argon2id
      uses t=3 here (v1 used t=2).
    * platform_info(): records CPU / host / OS so laptop and desktop-CPU runs can
      be merged and compared.
    * bootstrap_ci(): nonparametric CIs for the timing/coverage statistics a
      mid-tier reviewer will expect.
    * time_latency() can return the raw per-rep samples for CI computation.
"""

import hashlib
import os
import platform
import socket
import statistics
import time
from multiprocessing import get_context

import bcrypt
from argon2.low_level import Type, hash_secret_raw

# --------------------------------------------------------------------------- #
#  Hashing primitives -- uniform (password, salt, params) -> raw-digest bytes  #
# --------------------------------------------------------------------------- #

def h_hashchain(password: bytes, salt: bytes, params: dict) -> bytes:
    """Iterated hash chain == PBKDF2-HMAC-SHA256.  params: {'iterations': int}."""
    return hashlib.pbkdf2_hmac("sha256", password, salt,
                               params["iterations"], dklen=32)


def h_bcrypt(password: bytes, salt: bytes, params: dict) -> bytes:
    """bcrypt with adaptive cost factor.  params: {'cost': int}.
    bcrypt consumes its own 16-byte salt and truncates the password at 72 B."""
    return bcrypt.hashpw(password[:72], bcrypt.gensalt(params["cost"]))


def _scrypt_maxmem(N: int, r: int, p: int) -> int:
    # scrypt needs ~128*N*r bytes for V plus 128*r*p for B; give generous headroom.
    return 128 * N * r + 128 * r * p + (1 << 21)


def h_scrypt(password: bytes, salt: bytes, params: dict) -> bytes:
    """scrypt ROMix.  params: {'N': int (power of two), 'r': int, 'p': int}."""
    N, r, p = params["N"], params["r"], params["p"]
    return hashlib.scrypt(password, salt=salt, n=N, r=r, p=p,
                          dklen=32, maxmem=_scrypt_maxmem(N, r, p))


def h_argon2id(password: bytes, salt: bytes, params: dict) -> bytes:
    """Argon2id.  params: {'m_kib': int, 't': int, 'p': int}."""
    return hash_secret_raw(
        secret=password, salt=salt,
        time_cost=params["t"], memory_cost=params["m_kib"],
        parallelism=params["p"], hash_len=32, type=Type.ID,
    )


SCHEMES = {
    "hashchain": h_hashchain,
    "bcrypt":    h_bcrypt,
    "scrypt":    h_scrypt,
    "argon2id":  h_argon2id,
}

LABELS = {
    "hashchain": "PBKDF2 (hash chain)",
    "bcrypt":    "bcrypt",
    "scrypt":    "scrypt",
    "argon2id":  "Argon2id",
}
ORDER = ["hashchain", "bcrypt", "scrypt", "argon2id"]

# --------------------------------------------------------------------------- #
#  OWASP Password Storage Cheat Sheet (2024) / RFC 9106 recommended operating  #
#  points.  These are the "as-deployed" configs we benchmark explicitly, in    #
#  addition to the iso-latency sweep.                                          #
#                                                                              #
#    Argon2id : OWASP m=19 MiB, t=2, p=1 (minimum) and RFC-9106 2nd-recommended#
#               m=64 MiB, t=3, p=1.  We use t=3 as the primary anchor.         #
#    bcrypt   : work factor >= 12.                                             #
#    scrypt   : N=2^15 (32768), r=8, p=1  (RFC 7914 / OWASP).                  #
#    PBKDF2   : >= 600,000 iters HMAC-SHA256 (OWASP 2023); 310,000 is the      #
#               older floor.  We anchor at 600,000.                            #
# --------------------------------------------------------------------------- #

OWASP_PARAMS = {
    "hashchain": {"iterations": 600_000},
    "bcrypt":    {"cost": 12},
    "scrypt":    {"N": 1 << 15, "r": 8, "p": 1},
    "argon2id":  {"m_kib": 64 * 1024, "t": 3, "p": 1},
}

# A documented secondary OWASP-minimum Argon2id point, for sensitivity.
OWASP_ARGON2_MIN = {"m_kib": 19 * 1024, "t": 2, "p": 1}

# Theoretical per-evaluation working-set size in bytes (memory an attacker must
# commit per concurrent guess).  Drives the memory-hardness / VRAM discussion.
def working_set_bytes(scheme: str, params: dict) -> int:
    if scheme == "hashchain":
        return 64 * 2                      # two SHA-256 states; cache-resident
    if scheme == "bcrypt":
        return 4 * 1024                    # ~4 KiB Blowfish S-boxes, fixed
    if scheme == "scrypt":
        return 128 * params["N"] * params["r"]
    if scheme == "argon2id":
        return params["m_kib"] * 1024
    raise ValueError(scheme)


# --------------------------------------------------------------------------- #
#  Platform / provenance                                                       #
# --------------------------------------------------------------------------- #

def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or "unknown"


def platform_info() -> dict:
    """Provenance stamped into every results CSV so multi-machine runs merge."""
    return {
        "host": socket.gethostname(),
        "cpu": _cpu_model(),
        "cores_logical": os.cpu_count() or 0,
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
    }


# --------------------------------------------------------------------------- #
#  Timing                                                                      #
# --------------------------------------------------------------------------- #

SAMPLE_PW = b"correct horse battery staple 7!"   # representative login password
SAMPLE_SALT = b"\x13\x37" * 8                     # 16-byte salt


def time_once(scheme: str, params: dict, password: bytes = SAMPLE_PW,
              salt: bytes = SAMPLE_SALT) -> float:
    fn = SCHEMES[scheme]
    t0 = time.perf_counter()
    fn(password, salt, params)
    return time.perf_counter() - t0


def time_latency(scheme: str, params: dict, reps: int = 15, warmup: int = 3,
                 return_samples: bool = False):
    """Latency statistics (seconds) over `reps` timed calls.

    With return_samples=True the raw sorted sample list is included so callers
    can bootstrap confidence intervals on the median."""
    for _ in range(warmup):
        time_once(scheme, params)
    samples = [time_once(scheme, params) for _ in range(reps)]
    samples.sort()
    n = len(samples)
    def pct(q):
        idx = min(n - 1, int(round(q * (n - 1))))
        return samples[idx]
    stats = {
        "median": statistics.median(samples),
        "mean":   statistics.fmean(samples),
        "p95":    pct(0.95),
        "p99":    pct(0.99),
        "min":    samples[0],
        "max":    samples[-1],
        "reps":   n,
    }
    if return_samples:
        stats["samples"] = samples
    return stats


# --------------------------------------------------------------------------- #
#  Bootstrap confidence intervals (nonparametric, deterministic seed)          #
# --------------------------------------------------------------------------- #

def bootstrap_ci(samples, statistic=None, n_boot: int = 2000,
                 alpha: float = 0.05, seed: int = 1337):
    """Percentile bootstrap CI for a statistic (default: median) of `samples`.

    Deterministic given (samples, seed) so the paper's numbers are reproducible.
    Returns (point_estimate, lo, hi)."""
    import numpy as np
    if statistic is None:
        statistic = np.median
    arr = np.asarray(samples, dtype=float)
    if arr.size == 0:
        return (float("nan"), float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n_boot, arr.size))
    boot = statistic(arr[idx], axis=1)
    lo, hi = np.percentile(boot, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return (float(statistic(arr)), float(lo), float(hi))


# --------------------------------------------------------------------------- #
#  Peak-RSS measurement (spawn a clean child, sample VmRSS during the hashes)  #
# --------------------------------------------------------------------------- #

def _read_vmrss_kib() -> int:
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def _rss_sampler_child(scheme, params, q, n_hashes):
    """Run `n_hashes` evaluations in a fresh process while a sampler thread
    tracks peak resident set; report (start_rss, peak_rss) in KiB.

    Sampling *current* VmRSS (not ru_maxrss) avoids crediting import spikes to
    the hash and catches the transient buffer scrypt/Argon2 free per call."""
    import threading
    start = _read_vmrss_kib()
    peak = [start]
    stop = [False]
    def sampler():
        while not stop[0]:
            r = _read_vmrss_kib()
            if r > peak[0]:
                peak[0] = r
    th = threading.Thread(target=sampler)
    th.start()
    for _ in range(n_hashes):
        SCHEMES[scheme](SAMPLE_PW, SAMPLE_SALT, params)
    stop[0] = True
    th.join()
    q.put((start, peak[0]))


def measure_peak_rss_mib(scheme: str, params: dict, n_hashes: int = 5) -> float:
    """Peak resident set attributable to one evaluation, in MiB (spawned child)."""
    ctx = get_context("spawn")
    q = ctx.Queue()
    proc = ctx.Process(target=_rss_sampler_child, args=(scheme, params, q, n_hashes))
    proc.start()
    start, peak = q.get()
    proc.join()
    return max(0.0, (peak - start) / 1024.0)


# --------------------------------------------------------------------------- #
#  Intel RAPL energy (optional; counters often unreadable without privilege)   #
# --------------------------------------------------------------------------- #

_RAPL = "/sys/class/powercap/intel-rapl:0/energy_uj"

def rapl_available() -> bool:
    try:
        with open(_RAPL) as f:
            int(f.read())
        return True
    except Exception:
        return False

def rapl_energy_uj():
    try:
        with open(_RAPL) as f:
            return int(f.read())
    except Exception:
        return None


if __name__ == "__main__":
    # Self-check: every scheme at its OWASP point produces 32 bytes (except
    # bcrypt, whose hashpw returns the 60-byte modular-crypt string) and times.
    print("platform:", platform_info())
    print(f"{'scheme':10s} {'median_ms':>10s} {'p99_ms':>8s} "
          f"{'rss_MiB':>8s} {'workset_B':>14s}")
    for s in ORDER:
        p = OWASP_PARAMS[s]
        raw = SCHEMES[s](SAMPLE_PW, SAMPLE_SALT, p)
        lat = time_latency(s, p, reps=5, warmup=1)
        rss = measure_peak_rss_mib(s, p)
        ws = working_set_bytes(s, p)
        print(f"{s:10s} {lat['median']*1e3:10.2f} {lat['p99']*1e3:8.2f} "
              f"{rss:8.1f} {ws:14,d}")
    print("RAPL energy counter available:", rapl_available())
