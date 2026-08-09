# ===================================================================
#  PART A -- hashcat on this GPU: DEPLOYED (OWASP/iso) + CANNED (MD5/NTLM/...)
#  Same proven path as the 4090 run, plus canned benchmarks so this card
#  becomes a measured point on the hardware-inversion figure.
# ===================================================================
import base64, csv, glob, hashlib, json, os, re, shutil, ssl, subprocess, sys, tempfile, time, urllib.request, zipfile

HC_VERSION = "7.1.2"
HC_URLS = [
    f"https://github.com/hashcat/hashcat/releases/download/v{HC_VERSION}/hashcat-{HC_VERSION}.7z",
    f"https://hashcat.net/files/hashcat-{HC_VERSION}.7z",
]
BASE = os.getcwd()
ARCHIVE = os.path.join(BASE, f"hashcat-{HC_VERSION}.7z")
RES = os.path.join(BASE, "RESULTS_5090"); os.makedirs(RES, exist_ok=True)
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"

MODE  = {"bcrypt": 3200, "hashchain": 10900, "scrypt": 8900, "argon2id": 34000}
OWASP = {"hashchain": {"iterations": 600_000}, "bcrypt": {"cost": 12},
         "scrypt": {"N": 1 << 15, "r": 8, "p": 1}, "argon2id": {"m_kib": 64 * 1024, "t": 3, "p": 1}}
ISO = {
 "50":  {"hashchain": {"iterations": 240_000},   "bcrypt": {"cost": 10}, "scrypt": {"N": 16384,  "r": 8, "p": 1}, "argon2id": {"m_kib": 24576,  "t": 3, "p": 1}},
 "100": {"hashchain": {"iterations": 480_000},   "bcrypt": {"cost": 11}, "scrypt": {"N": 32768,  "r": 8, "p": 1}, "argon2id": {"m_kib": 49152,  "t": 3, "p": 1}},
 "250": {"hashchain": {"iterations": 1_200_000}, "bcrypt": {"cost": 12}, "scrypt": {"N": 131072, "r": 8, "p": 1}, "argon2id": {"m_kib": 98304,  "t": 3, "p": 1}},
 "500": {"hashchain": {"iterations": 2_000_000}, "bcrypt": {"cost": 13}, "scrypt": {"N": 262144, "r": 8, "p": 1}, "argon2id": {"m_kib": 196608, "t": 3, "p": 1}},
}
# canned modes for the raw INT32 inversion (hashcat -b uses its optimal params).
CANNED = {"MD5": 0, "NTLM": 1000, "SHA1": 100, "SHA2-256": 1400, "bcrypt-cost5-canned": 3200}

def sh(cmd, **kw):
    print("$", " ".join(cmd)); sys.stdout.flush()
    return subprocess.run(cmd, **kw)

sh([sys.executable, "-m", "pip", "install", "-q", "--root-user-action=ignore", "--upgrade", "bcrypt", "argon2-cffi"])
import bcrypt
from argon2.low_level import Type, hash_secret
from argon2 import PasswordHasher

def download():
    if os.path.exists(ARCHIVE) and os.path.getsize(ARCHIVE) > 1_000_000 and open(ARCHIVE, "rb").read(6) == SEVENZ_MAGIC:
        print("hashcat archive present"); return True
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

def extract():
    if find_hashcat(): return True
    exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not exe:
        print("installing p7zip-full ...")
        subprocess.run(["apt-get", "update", "-y"], capture_output=True, text=True)
        subprocess.run(["apt-get", "install", "-y", "p7zip-full"], capture_output=True, text=True)
        exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if exe:
        sh([exe, "x", "-y", "-bso0", "-bsp0", f"-o{BASE}", ARCHIVE]);
        if find_hashcat(): return True
    return False

assert download() and extract(), "hashcat download/extract failed"
HC = find_hashcat(); os.chmod(HC, 0o755); print("hashcat:", HC)

info = subprocess.run([HC, "-I"], capture_output=True, text=True, errors="replace", cwd=os.path.dirname(HC))
INFO = info.stdout + info.stderr
open(os.path.join(RES, "attacker_devices.txt"), "w").write(INFO)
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
g = re.search(r"Name\.+:\s*(.+)", INFO); GPU = g.group(1).strip() if g else "unknown"
print("GPU:", GPU, "| backend:", BACKEND)

def gen_bcrypt(p):    return bcrypt.hashpw(b"benchmark-secret", bcrypt.gensalt(p["cost"])).decode()
def gen_hashchain(p):
    salt = b"0123456789abcdef"; dk = hashlib.pbkdf2_hmac("sha256", b"benchmark-secret", salt, p["iterations"], 32)
    b = lambda x: base64.b64encode(x).decode(); return f"sha256:{p['iterations']}:{b(salt)}:{b(dk)}"
def gen_scrypt(p):
    N, r, pp = p["N"], p["r"], p["p"]; salt = b"0123456789abcdef"
    dk = hashlib.scrypt(b"benchmark-secret", salt=salt, n=N, r=r, p=pp, dklen=32, maxmem=128*N*r+128*r*pp+(1<<21))
    b = lambda x: base64.b64encode(x).decode(); return f"SCRYPT:{N}:{r}:{pp}:{b(salt)}:{b(dk)}"
def gen_argon2id(p):
    salt = b"0123456789abcdef0123456789abcdef"
    return hash_secret(b"benchmark-secret", salt, time_cost=p["t"], memory_cost=p["m_kib"], parallelism=p["p"], hash_len=32, type=Type.ID).decode()
GEN = {"bcrypt": gen_bcrypt, "hashchain": gen_hashchain, "scrypt": gen_scrypt, "argon2id": gen_argon2id}

_SPEED = re.compile(r"Speed\.#\d+\.*:\s*([\d.]+)\s*([kMGT]?)H/s"); _MULT = {"":1,"k":1e3,"M":1e6,"G":1e9,"T":1e12}
def speed_only(mode, hstr):
    hf = os.path.join(tempfile.gettempdir(), f"_a_{mode}.hash"); open(hf,"w").write(hstr+"\n")
    cmd = [HC,"-m",str(mode),"--speed-only","--quiet","--self-test-disable","--potfile-disable",hf,"-a","3","?a?a?a?a?a?a?a"]+EXTRA
    try: out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=900, cwd=os.path.dirname(HC))
    except subprocess.TimeoutExpired: return float("nan"), 0
    devs = [float(m.group(1))*_MULT[m.group(2)] for m in _SPEED.finditer(out.stdout+out.stderr)]
    if not devs: print("   [warn] no Speed for", mode, "->", (out.stdout+out.stderr)[-200:]); return float("nan"), 0
    return sum(devs), len(devs)
def benchmark(mode):
    cmd = [HC,"-b","-m",str(mode),"--quiet"]+EXTRA
    try: out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=900, cwd=os.path.dirname(HC))
    except subprocess.TimeoutExpired: return float("nan")
    devs = [float(m.group(1))*_MULT[m.group(2)] for m in _SPEED.finditer(out.stdout+out.stderr)]
    return sum(devs) if devs else float("nan")

# --- deployed sweep (same as 4090) ---
rows = []; work = [(s,"OWASP",OWASP[s]) for s in MODE]
for tgt, sch in ISO.items():
    for s, prm in sch.items(): work.append((s, f"iso{tgt}ms", prm))
print("\n--- deployed (OWASP + iso) ---")
for scheme, label, params in work:
    hstr = GEN[scheme](params); total, nd = speed_only(MODE[scheme], hstr)
    print(f"  {scheme:10s} {label:9s} -> {total:,.1f} H/s")
    rows.append({"scheme":scheme,"mode":MODE[scheme],"label":label,"params":json.dumps(params),"total_hps":total,"n_devices":nd,"valid":True})
with open(os.path.join(RES,"attacker_throughput_5090.csv"),"w",newline="") as f:
    w=csv.DictWriter(f,fieldnames=["scheme","mode","label","params","total_hps","n_devices","valid"]); w.writeheader(); w.writerows(rows)

# --- canned raw-hash benchmarks (the inversion proper) ---
print("\n--- canned raw-hash benchmarks ---")
crows = []
for name, mode in CANNED.items():
    hps = benchmark(mode); print(f"  {name:20s} (m{mode}) -> {hps/1e9:,.1f} GH/s" if hps==hps else f"  {name}: nan")
    crows.append({"name":name,"mode":mode,"hps":hps})
with open(os.path.join(RES,"canned_5090.csv"),"w",newline="") as f:
    w=csv.DictWriter(f,fieldnames=["name","mode","hps"]); w.writeheader(); w.writerows(crows)

meta = {"exp":"A1/A2-5090","gpu":GPU,"hashcat_version":HC_VERSION,"backend":BACKEND,
        "timestamp_local":time.strftime("%Y-%m-%d %H:%M:%S"),
        "note":"rented flagship: deployed OWASP/iso (--speed-only) + canned -b raw hashes for the inversion."}
json.dump(meta, open(os.path.join(RES,"run_meta_5090.json"),"w"), indent=2)
with zipfile.ZipFile("RESULTS_BRING_BACK_5090.zip","w",zipfile.ZIP_DEFLATED) as z:
    for fn in ("attacker_throughput_5090.csv","canned_5090.csv","attacker_devices.txt","run_meta_5090.json"):
        z.write(os.path.join(RES,fn), fn)
print("\n-----8<----- PART A (hashcat) RESULTS -----8<-----")
print("# meta:", json.dumps(meta))
print("# deployed:"); print(open(os.path.join(RES,"attacker_throughput_5090.csv")).read().rstrip())
print("# canned:");   print(open(os.path.join(RES,"canned_5090.csv")).read().rstrip())
print("-----8<----- END PART A -----8<-----")
print("Part A done -> RESULTS_BRING_BACK_5090.zip. Now run Part B (PassGPT).")
