#!/usr/bin/env python3
"""
run_attacker_bench.py -- EXP-A1: attacker verification throughput on a GPU.

RUN THIS ON THE DESKTOP (the machine with the NVIDIA GPU + hashcat installed).
It is self-contained except for: python3, hashcat (>=6.2 for bcrypt/scrypt/PBKDF2;
>=7.0 for native GPU Argon2 mode 34000), and pip packages `bcrypt` and `argon2-cffi`.

Why not just `hashcat -b`?  hashcat's built-in benchmark uses *canned* parameters
(e.g. bcrypt at cost 5), which is exactly the mistake that produced the bogus
"200k H/s bcrypt" figure circulating online.  We instead generate target hashes
at the *OWASP / RFC-9106* parameters (and at the iso-latency operating points from
EXP-D1), then use `hashcat --speed-only`, which reports the true hashrate for the
actual hash parameters without running a full crack.

Outputs (write back to the laptop repo's results/):
    attacker_throughput.csv   scheme, mode, label, params, device_hps, total_hps, ...
    attacker_devices.txt      `hashcat -I` dump (GPU model, VRAM) for provenance

Usage:
    python3 run_attacker_bench.py --hashcat /path/to/hashcat [--iso ../results/iso_latency.json]
                                  [--out attacker_throughput.csv] [--vram-sweep]
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile

# hashcat mode numbers.  argon2id = 34000 is hashcat 7's NATIVE GPU Argon2 kernel.
# (Mode 70000 is only the PHC *reference* impl via the assimilation bridge -- slow,
#  CPU-bound and crash-prone, see hashcat issue #4230 -- so we measure 34000.)
MODE = {"bcrypt": 3200, "hashchain": 10900, "scrypt": 8900, "argon2id": 34000}

# Extra hashcat flags applied to every invocation (set from --cuda-only in main).
EXTRA_FLAGS = []

# OWASP / RFC-9106 anchors (mirror experiments/common.py OWASP_PARAMS)
OWASP = {
    "hashchain": {"iterations": 600_000},
    "bcrypt":    {"cost": 12},
    "scrypt":    {"N": 1 << 15, "r": 8, "p": 1},
    "argon2id":  {"m_kib": 64 * 1024, "t": 3, "p": 1},
}


# --------------------------------------------------------------------------- #
#  Hash generation in hashcat-parseable formats, at chosen parameters          #
# --------------------------------------------------------------------------- #

def gen_bcrypt(params):
    import bcrypt
    # hashcat -m 3200 takes the standard $2b$<cost>$... modular-crypt string.
    return bcrypt.hashpw(b"benchmark-secret", bcrypt.gensalt(params["cost"])).decode()


def gen_hashchain(params):
    import hashlib
    salt = b"0123456789abcdef"
    dk = hashlib.pbkdf2_hmac("sha256", b"benchmark-secret", salt,
                             params["iterations"], dklen=32)
    b64 = lambda x: base64.b64encode(x).decode()
    # hashcat -m 10900: sha256:<iter>:<b64 salt>:<b64 dk>
    return f"sha256:{params['iterations']}:{b64(salt)}:{b64(dk)}"


def gen_scrypt(params):
    import hashlib
    N, r, p = params["N"], params["r"], params["p"]
    salt = b"0123456789abcdef"
    dk = hashlib.scrypt(b"benchmark-secret", salt=salt, n=N, r=r, p=p,
                        dklen=32, maxmem=128 * N * r + 128 * r * p + (1 << 21))
    b64 = lambda x: base64.b64encode(x).decode()
    # hashcat -m 8900: SCRYPT:N:r:p:<b64 salt>:<b64 dk>
    return f"SCRYPT:{N}:{r}:{p}:{b64(salt)}:{b64(dk)}"


def gen_argon2id(params):
    # hashcat -m 34000 (native GPU Argon2) takes the PHC encoded string, but it
    # *requires a 32-byte salt* (module constraint [32,32]); a 16-byte salt is
    # silently rejected with no Speed line.  hash_len 32 is allowed (16 or 32).
    from argon2.low_level import Type, hash_secret
    salt = b"0123456789abcdef0123456789abcdef"   # 32 bytes -- required by -m 34000
    enc = hash_secret(b"benchmark-secret", salt,
                      time_cost=params["t"], memory_cost=params["m_kib"],
                      parallelism=params["p"], hash_len=32, type=Type.ID)
    return enc.decode()


GEN = {"bcrypt": gen_bcrypt, "hashchain": gen_hashchain,
       "scrypt": gen_scrypt, "argon2id": gen_argon2id}


# --------------------------------------------------------------------------- #
#  hashcat --speed-only driver                                                 #
# --------------------------------------------------------------------------- #

_SPEED_RE = re.compile(r"Speed\.#\d+\.*:\s*([\d.]+)\s*([kMGT]?)H/s")
_MULT = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}


def speed_only(hashcat, mode, hash_str, extra=None):
    """Return (total_hps, per_device_hps:list) via `hashcat --speed-only`.

    Uses a tiny mask attack (-a 3) as the candidate source; --speed-only stops
    after a short timed probe and prints per-device Speed lines."""
    hf = os.path.join(tempfile.gettempdir(), f"_atk_{mode}.hash")
    with open(hf, "w") as f:
        f.write(hash_str + "\n")
    # --self-test-disable: hashcat's scrypt (8900) self-test hash is baked at
    # N=2^14; any other N (e.g. OWASP N=2^15) trips "Incompatible self-test
    # configuration" and yields NO speed line.  Disabling the self-test is safe
    # for a --speed-only measurement (we measure rate, not crack correctness).
    cmd = [hashcat, "-m", str(mode), "--speed-only", "--quiet",
           "--self-test-disable", "--potfile-disable", hf, "-a", "3", "?a?a?a?a?a?a?a"]
    if extra:
        cmd[5:5] = extra
    cmd += EXTRA_FLAGS
    # Run from hashcat's own dir so the portable Windows build finds its kernel
    # files (OpenCL/, modules/) when invoked by absolute path.
    hc_dir = os.path.dirname(os.path.abspath(hashcat))
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=900,
                             cwd=hc_dir if hc_dir else None)
    except subprocess.TimeoutExpired:
        return float("nan"), []
    text = out.stdout + "\n" + out.stderr
    devs = []
    for m in _SPEED_RE.finditer(text):
        devs.append(float(m.group(1)) * _MULT[m.group(2)])
    if not devs:
        sys.stderr.write(f"[warn] no Speed line for mode {mode}:\n{text[-800:]}\n")
        return float("nan"), []
    return sum(devs), devs


def cross_validate_argon2(hash_str):
    """Confirm the Argon2 hashcat target is well-formed by verifying it locally
    (mode 70000 is new/flaky; we want to know the hash itself is valid)."""
    try:
        from argon2 import PasswordHasher
        from argon2.low_level import Type
        PasswordHasher().verify(hash_str, "benchmark-secret")
        return True
    except Exception as e:
        sys.stderr.write(f"[warn] argon2 local verify failed: {e}\n")
        return False


# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hashcat", default="hashcat", help="path to hashcat binary")
    ap.add_argument("--iso", default=None, help="results/iso_latency.json from EXP-D1")
    ap.add_argument("--out", default="attacker_throughput.csv")
    ap.add_argument("--vram-sweep", action="store_true",
                    help="also sweep scrypt N / argon2 m to show the VRAM-bound collapse")
    ap.add_argument("--cuda-only", action="store_true",
                    help="pass --backend-ignore-opencl so only the NVIDIA CUDA device is "
                         "benchmarked (excludes an Intel iGPU / CUDA+OpenCL double counting)")
    ap.add_argument("--device-id", default=None,
                    help="confine hashcat to this backend device id (-d N). Use this instead "
                         "of --cuda-only when the CUDA SDK/NVRTC is absent and hashcat can only "
                         "run via OpenCL: it pins the NVIDIA GPU and still excludes the iGPU.")
    args = ap.parse_args()

    global EXTRA_FLAGS
    EXTRA_FLAGS = []
    if args.cuda_only:
        EXTRA_FLAGS += ["--backend-ignore-opencl"]
    if args.device_id:
        EXTRA_FLAGS += ["-d", str(args.device_id)]

    # Device provenance.
    try:
        info = subprocess.run([args.hashcat, "-I"] + EXTRA_FLAGS,
                              capture_output=True, text=True, timeout=120)
        with open("attacker_devices.txt", "w") as f:
            f.write(info.stdout + info.stderr)
        print("wrote attacker_devices.txt")
    except Exception as e:
        print("[warn] hashcat -I failed:", e)

    # Build the (scheme, label, params) work list: OWASP + iso-latency points.
    work = [(s, "OWASP", OWASP[s]) for s in MODE]
    if args.iso and os.path.exists(args.iso):
        iso = json.load(open(args.iso)).get("targets", {})
        for tgt, schemes in iso.items():
            for s, e in schemes.items():
                work.append((s, f"iso{tgt}ms", e["params"]))

    rows = []
    for scheme, label, params in work:
        try:
            hstr = GEN[scheme](params)
        except Exception as e:
            print(f"[skip] gen {scheme} {label}: {e}")
            continue
        ok = cross_validate_argon2(hstr) if scheme == "argon2id" else True
        total, devs = speed_only(args.hashcat, MODE[scheme], hstr)
        print(f"  {scheme:10s} {label:10s} {json.dumps(params)}  "
              f"-> {total:,.1f} H/s  (devs={['%.0f'%d for d in devs]})  "
              f"{'argon2-ok' if scheme=='argon2id' and ok else ''}")
        rows.append({"scheme": scheme, "mode": MODE[scheme], "label": label,
                     "params": json.dumps(params), "total_hps": total,
                     "n_devices": len(devs), "valid": ok})

    if args.vram_sweep:
        print("\n--- VRAM-bound sweep (memory-hard schemes) ---")
        for N in [1 << 14, 1 << 15, 1 << 16, 1 << 17]:
            p = {"N": N, "r": 8, "p": 1}
            total, _ = speed_only(args.hashcat, MODE["scrypt"], gen_scrypt(p))
            rows.append({"scheme": "scrypt", "mode": 8900, "label": "vram-sweep",
                         "params": json.dumps(p), "total_hps": total,
                         "n_devices": 0, "valid": True})
            print(f"  scrypt N=2^{N.bit_length()-1}  -> {total:,.1f} H/s")
        for m in [19, 32, 64, 128, 256, 512, 1024]:
            p = {"m_kib": m * 1024, "t": 3, "p": 1}
            total, _ = speed_only(args.hashcat, MODE["argon2id"], gen_argon2id(p))
            rows.append({"scheme": "argon2id", "mode": 70000, "label": "vram-sweep",
                         "params": json.dumps(p), "total_hps": total,
                         "n_devices": 0, "valid": True})
            print(f"  argon2id m={m}MiB  -> {total:,.1f} H/s")

    import csv
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scheme", "mode", "label", "params",
                                          "total_hps", "n_devices", "valid"])
        w.writeheader()
        w.writerows(rows)
    print(f"\nwrote {args.out} ({len(rows)} rows). Copy it back to the laptop repo's results/.")


if __name__ == "__main__":
    main()
