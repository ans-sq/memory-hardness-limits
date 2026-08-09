# ===================================================================
#  EXP-A1 -- attacker throughput on this RTX 4090 (vast.ai / Jupyter)
#  Self-contained.  ~15-40 min.  First run of each hash type compiles
#  a GPU kernel (slow once) -- do not interrupt.
# ===================================================================
import base64, csv, glob, hashlib, io, json, os, re, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

HC_VERSION = "7.1.2"
HC_URLS = [
    f"https://github.com/hashcat/hashcat/releases/download/v{HC_VERSION}/hashcat-{HC_VERSION}.7z",
    f"https://hashcat.net/files/hashcat-{HC_VERSION}.7z",
]
BASE = os.getcwd()
ARCHIVE = os.path.join(BASE, f"hashcat-{HC_VERSION}.7z")
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"

MODE  = {"bcrypt": 3200, "hashchain": 10900, "scrypt": 8900, "argon2id": 34000}
OWASP = {"hashchain": {"iterations": 600_000}, "bcrypt": {"cost": 12},
         "scrypt": {"N": 1 << 15, "r": 8, "p": 1}, "argon2id": {"m_kib": 64 * 1024, "t": 3, "p": 1}}
ISO = {  # iso-latency operating points from EXP-D1 (the laptop calibration)
 "50":  {"hashchain": {"iterations": 240_000},   "bcrypt": {"cost": 10}, "scrypt": {"N": 16384,  "r": 8, "p": 1}, "argon2id": {"m_kib": 24576,  "t": 3, "p": 1}},
 "100": {"hashchain": {"iterations": 480_000},   "bcrypt": {"cost": 11}, "scrypt": {"N": 32768,  "r": 8, "p": 1}, "argon2id": {"m_kib": 49152,  "t": 3, "p": 1}},
 "250": {"hashchain": {"iterations": 1_200_000}, "bcrypt": {"cost": 12}, "scrypt": {"N": 131072, "r": 8, "p": 1}, "argon2id": {"m_kib": 98304,  "t": 3, "p": 1}},
 "500": {"hashchain": {"iterations": 2_000_000}, "bcrypt": {"cost": 13}, "scrypt": {"N": 262144, "r": 8, "p": 1}, "argon2id": {"m_kib": 196608, "t": 3, "p": 1}},
}

def sh(cmd, **kw):
    print("$", " ".join(cmd)); sys.stdout.flush()
    return subprocess.run(cmd, **kw)

# ---- deps ---------------------------------------------------------------
sh([sys.executable, "-m", "pip", "install", "-q", "--root-user-action=ignore",
    "--upgrade", "bcrypt", "argon2-cffi"])
import bcrypt
from argon2.low_level import Type, hash_secret
from argon2 import PasswordHasher

# ---- download hashcat ---------------------------------------------------
def download():
    if os.path.exists(ARCHIVE) and os.path.getsize(ARCHIVE) > 1_000_000 and open(ARCHIVE, "rb").read(6) == SEVENZ_MAGIC:
        print("hashcat archive already present"); return True
    ctx = ssl.create_default_context()
    for url in HC_URLS:
        try:
            print("downloading", url); sys.stdout.flush()
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, context=ctx, timeout=120) as r, open(ARCHIVE, "wb") as f:
                while True:
                    b = r.read(1 << 20)
                    if not b: break
                    f.write(b)
            if open(ARCHIVE, "rb").read(6) == SEVENZ_MAGIC: return True
        except Exception as e:
            print("  failed:", e)
    return False

def find_hashcat():
    for name in ("hashcat.bin", "hashcat", "hashcat.exe"):
        hits = glob.glob(os.path.join(BASE, "**", name), recursive=True)
        if hits: return hits[0]
    return None

# ---- extract: hashcat's .7z uses the BCJ2 filter, which py7zr CANNOT
#      decode -> use the system 7z (install p7zip-full if absent). --------
def extract():
    if find_hashcat():
        print("hashcat already extracted"); return True
    exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not exe:
        print("installing p7zip-full ...")
        subprocess.run(["apt-get", "update", "-y"], capture_output=True, text=True)
        subprocess.run(["apt-get", "install", "-y", "p7zip-full"], capture_output=True, text=True)
        exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if exe:
        sh([exe, "x", "-y", "-bso0", "-bsp0", f"-o{BASE}", ARCHIVE])
        if find_hashcat(): return True
    # last resort (works only if the build is NOT BCJ2-compressed)
    try:
        import py7zr
        with py7zr.SevenZipFile(ARCHIVE, "r") as z: z.extractall(BASE)
    except Exception as e:
        print("py7zr fallback failed:", e)
    return bool(find_hashcat())

assert download(), "could not download hashcat"
assert extract(), ("could not extract hashcat. Install 7z manually:\n"
                   "  !apt-get update && apt-get install -y p7zip-full\n"
                   f"  !7z x -y {ARCHIVE}")
HC = find_hashcat(); assert HC, "hashcat binary not found after extract"
os.chmod(HC, 0o755)
print("hashcat:", HC)

# ---- backend selection (CUDA if usable, else pin the NVIDIA device) -----
info = subprocess.run([HC, "-I"], capture_output=True, text=True, errors="replace",
                      cwd=os.path.dirname(HC))
INFO = info.stdout + info.stderr
open("attacker_devices.txt", "w").write(INFO)
def backend_flags(txt):
    if re.search(r"^CUDA Info", txt, re.M) and "Failed to initialize NVIDIA RTC" not in txt:
        return ["--backend-ignore-opencl"], "CUDA backend"
    cur = nid = None
    for ln in txt.splitlines():
        m = re.search(r"Backend Device ID #0*(\d+)", ln)
        if m: cur = m.group(1)
        elif cur and "Name" in ln and re.search(r"NVIDIA|GeForce|RTX", ln, re.I): nid = cur; break
    return (["-d", nid], f"OpenCL backend (device {nid})") if nid else ([], "auto")
EXTRA, BACKEND = backend_flags(INFO)
g = re.search(r"Name\.+:\s*(.+)", INFO)
GPU = g.group(1).strip() if g else "unknown"
print("GPU:", GPU, "| backend:", BACKEND, "| flags:", EXTRA or "none")

# ---- hash generators (hashcat-parseable, at the chosen params) ----------
def gen_bcrypt(p):    return bcrypt.hashpw(b"benchmark-secret", bcrypt.gensalt(p["cost"])).decode()
def gen_hashchain(p):
    salt = b"0123456789abcdef"
    dk = hashlib.pbkdf2_hmac("sha256", b"benchmark-secret", salt, p["iterations"], dklen=32)
    b = lambda x: base64.b64encode(x).decode()
    return f"sha256:{p['iterations']}:{b(salt)}:{b(dk)}"
def gen_scrypt(p):
    N, r, pp = p["N"], p["r"], p["p"]; salt = b"0123456789abcdef"
    dk = hashlib.scrypt(b"benchmark-secret", salt=salt, n=N, r=r, p=pp, dklen=32,
                        maxmem=128 * N * r + 128 * r * pp + (1 << 21))
    b = lambda x: base64.b64encode(x).decode()
    return f"SCRYPT:{N}:{r}:{pp}:{b(salt)}:{b(dk)}"
def gen_argon2id(p):
    salt = b"0123456789abcdef0123456789abcdef"  # mode 34000 REQUIRES a 32-byte salt
    return hash_secret(b"benchmark-secret", salt, time_cost=p["t"], memory_cost=p["m_kib"],
                       parallelism=p["p"], hash_len=32, type=Type.ID).decode()
GEN = {"bcrypt": gen_bcrypt, "hashchain": gen_hashchain, "scrypt": gen_scrypt, "argon2id": gen_argon2id}

_SPEED = re.compile(r"Speed\.#\d+\.*:\s*([\d.]+)\s*([kMGT]?)H/s")
_MULT = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}
def speed_only(mode, hstr):
    hf = os.path.join(tempfile.gettempdir(), f"_atk_{mode}.hash")
    open(hf, "w").write(hstr + "\n")
    cmd = [HC, "-m", str(mode), "--speed-only", "--quiet", "--self-test-disable",
           "--potfile-disable", hf, "-a", "3", "?a?a?a?a?a?a?a"] + EXTRA
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                             timeout=900, cwd=os.path.dirname(HC))
    except subprocess.TimeoutExpired:
        return float("nan"), 0
    devs = [float(m.group(1)) * _MULT[m.group(2)] for m in _SPEED.finditer(out.stdout + out.stderr)]
    if not devs:
        print("   [warn] no Speed line for mode", mode, "->", (out.stdout + out.stderr)[-300:])
        return float("nan"), 0
    return sum(devs), len(devs)

# ---- run the sweep ------------------------------------------------------
rows = []
work = [(s, "OWASP", OWASP[s]) for s in MODE]
for tgt, schemes in ISO.items():
    for s, prm in schemes.items():
        work.append((s, f"iso{tgt}ms", prm))
print("\n--- OWASP + iso-latency operating points ---")
for scheme, label, params in work:
    try: hstr = GEN[scheme](params)
    except Exception as e: print("  [skip]", scheme, label, e); continue
    ok = True
    if scheme == "argon2id":
        try: PasswordHasher().verify(hstr, "benchmark-secret")
        except Exception as e: ok = False; print("  [warn] argon2 verify:", e)
    total, nd = speed_only(MODE[scheme], hstr)
    print(f"  {scheme:10s} {label:9s} {json.dumps(params)} -> {total:,.1f} H/s (devs={nd})")
    rows.append({"scheme": scheme, "mode": MODE[scheme], "label": label,
                 "params": json.dumps(params), "total_hps": total, "n_devices": nd, "valid": ok})

print("\n--- VRAM-bound sweep ---")
for N in [1 << 14, 1 << 15, 1 << 16, 1 << 17]:
    p = {"N": N, "r": 8, "p": 1}; total, _ = speed_only(8900, gen_scrypt(p))
    rows.append({"scheme": "scrypt", "mode": 8900, "label": "vram-sweep", "params": json.dumps(p),
                 "total_hps": total, "n_devices": 0, "valid": True})
    print(f"  scrypt N=2^{N.bit_length()-1} -> {total:,.1f} H/s")
for m in [19, 32, 64, 128, 256, 512, 1024]:
    p = {"m_kib": m * 1024, "t": 3, "p": 1}; total, _ = speed_only(34000, gen_argon2id(p))
    rows.append({"scheme": "argon2id", "mode": 70000, "label": "vram-sweep", "params": json.dumps(p),
                 "total_hps": total, "n_devices": 0, "valid": True})
    print(f"  argon2id m={m}MiB -> {total:,.1f} H/s")

# ---- write outputs + paste-back block ----------------------------------
with open("attacker_throughput.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["scheme", "mode", "label", "params", "total_hps", "n_devices", "valid"])
    w.writeheader(); w.writerows(rows)
meta = {"exp": "A1", "hashcat_version": HC_VERSION, "gpu": GPU, "platform": sys.platform,
        "python": sys.version.split()[0], "timestamp_local": time.strftime("%Y-%m-%d %H:%M:%S"),
        "backend": BACKEND, "argon2_mode": 34000,
        "note": "H/s via hashcat --speed-only at OWASP + iso-latency params; rented RTX 4090 (vast.ai)."}
json.dump(meta, open("run_meta.json", "w"), indent=2)

import zipfile
with zipfile.ZipFile("RESULTS_BRING_BACK.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for fn in ("attacker_throughput.csv", "attacker_devices.txt", "run_meta.json"):
        z.write(fn)

print("\n-----8<----- EXP-A1 RESULTS -----8<-----")
print("# run_meta:", json.dumps(meta))
print("# attacker_throughput.csv:")
print(open("attacker_throughput.csv").read().rstrip())
print("-----8<----- END -----8<-----")
print("\nDONE. Copy the block above to Claude, or download RESULTS_BRING_BACK.zip, then DESTROY the instance.")
