#!/usr/bin/env python3
"""
bootstrap.py  --  one-command driver for EXP-A1 on the Windows RTX desktop.

What it does, start to finish (you should not need to type anything):
  0. checks the NVIDIA GPU is visible
  1. installs the 3 Python packages the benchmark needs (bcrypt, argon2-cffi, py7zr)
  2. downloads the official portable hashcat 7.1.2 (.7z) and extracts it
  3. confirms hashcat can see the GPU
  4. runs run_attacker_bench.py at the deployed OWASP / iso-latency parameters
  5. bundles the results AND prints them so you can paste them straight back

Just run it (double-click RUN_ME.bat, or `python bootstrap.py`) and let it work.
Expect 20-60 minutes; the first run of each hash type compiles a GPU kernel, which
is slow but only happens once. Do not close the window.
"""
import glob
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import time
import traceback
import urllib.request
import zipfile

HC_VERSION = "7.1.2"
HC_URLS = [
    f"https://github.com/hashcat/hashcat/releases/download/v{HC_VERSION}/hashcat-{HC_VERSION}.7z",
    f"https://hashcat.net/files/hashcat-{HC_VERSION}.7z",
    f"https://downloads.sourceforge.net/project/hashcat.mirror/v{HC_VERSION}/hashcat-{HC_VERSION}.7z",
]
HERE = os.path.dirname(os.path.abspath(__file__))
ARCHIVE = os.path.join(HERE, f"hashcat-{HC_VERSION}.7z")
RESULTS_DIR = os.path.join(HERE, "RESULTS_BRING_BACK")
LOG_PATH = os.path.join(HERE, "bootstrap_log.txt")
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"

_log_fh = open(LOG_PATH, "w", encoding="utf-8")


def say(msg=""):
    line = str(msg)
    print(line, flush=True)
    _log_fh.write(line + "\n")
    _log_fh.flush()


def banner(t):
    say("\n" + "=" * 68)
    say(t)
    say("=" * 68)


def run(cmd, **kw):
    """Run a command, streaming combined stdout/stderr to console + log."""
    say("$ " + (" ".join(cmd) if isinstance(cmd, list) else str(cmd)))
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace", **kw)
    except FileNotFoundError as e:
        say(f"  [could not start] {e}")
        return 127, ""
    buf = []
    for line in p.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        _log_fh.write(line)
        buf.append(line)
    p.wait()
    _log_fh.flush()
    return p.returncode, "".join(buf)


# --------------------------------------------------------------------------- #

def find_nvidia_smi():
    for c in ["nvidia-smi",
              r"C:\Windows\System32\nvidia-smi.exe",
              r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe"]:
        if shutil.which(c) or os.path.exists(c):
            return c
    return None


def pip_install(pkgs):
    rc, _ = run([sys.executable, "-m", "pip", "install", "--upgrade"] + pkgs)
    return rc == 0


def download():
    if os.path.exists(ARCHIVE) and os.path.getsize(ARCHIVE) > 1_000_000:
        with open(ARCHIVE, "rb") as f:
            if f.read(6) == SEVENZ_MAGIC:
                say(f"already downloaded: {ARCHIVE}")
                return True
        say("existing download looks corrupt; re-fetching.")
    ctx = ssl.create_default_context()
    headers = {"User-Agent": "Mozilla/5.0 (hashbench-bootstrap)"}
    for url in HC_URLS:
        try:
            say(f"downloading {url}")
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, context=ctx, timeout=60) as r, open(ARCHIVE, "wb") as f:
                total = int(r.headers.get("Content-Length", 0))
                done, next_mark = 0, 10
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    done += len(chunk)
                    if done / 1e6 >= next_mark:
                        tail = f" / {total/1e6:.0f} MB" if total else ""
                        say(f"  {done/1e6:6.0f} MB{tail}")
                        next_mark += 10
            with open(ARCHIVE, "rb") as f:
                if f.read(6) != SEVENZ_MAGIC:
                    say("  downloaded file is not a 7z archive (got an error page?). Trying next mirror.")
                    continue
            say(f"  saved {ARCHIVE} ({os.path.getsize(ARCHIVE)/1e6:.1f} MB)")
            return True
        except Exception as e:
            say(f"  failed: {e}")
    return False


def extract():
    if find_hashcat():
        say("hashcat already extracted.")
        return True
    try:
        import py7zr
        say("extracting with py7zr ...")
        with py7zr.SevenZipFile(ARCHIVE, "r") as z:
            z.extractall(HERE)
        return bool(find_hashcat())
    except Exception as e:
        say(f"  py7zr failed: {e}")
    # fallback: Windows 10/11 bundled bsdtar can usually read .7z
    rc, _ = run(["tar", "-xf", ARCHIVE], cwd=HERE)
    if rc == 0 and find_hashcat():
        return True
    return False


def find_hashcat():
    # The portable .7z ships BOTH hashcat.exe and hashcat.bin; pick the binary
    # that matches the OS (on Linux, hashcat.exe must not be selected first).
    names = ("hashcat.exe", "hashcat.bin", "hashcat") if os.name == "nt" \
            else ("hashcat.bin", "hashcat", "hashcat.exe")
    for name in names:
        hits = glob.glob(os.path.join(HERE, "**", name), recursive=True)
        if hits:
            return hits[0]
    return None


def hashcat_devices(hc):
    rc, txt = run([hc, "-I"], cwd=os.path.dirname(hc))
    with open(os.path.join(RESULTS_DIR, "attacker_devices.txt"), "w", encoding="utf-8") as f:
        f.write(txt)
    up = txt.upper()
    has_nvidia = any(k in up for k in ("NVIDIA", "RTX", "GEFORCE"))
    return has_nvidia, txt


def backend_strategy(devices_txt):
    """Decide how to confine hashcat to the NVIDIA GPU, given what `hashcat -I` reports.

    Some machines have the NVIDIA *runtime* but not the CUDA SDK / NVRTC, so hashcat's
    CUDA backend fails ("Failed to initialize NVIDIA RTC library") and silently falls
    back to OpenCL.  In that state, --backend-ignore-opencl (what --cuda-only does)
    removes the ONLY working backend and every measurement comes back NaN.  So:
      * CUDA backend usable  -> ["--cuda-only"]                 (clean, fastest)
      * CUDA backend missing -> ["--device-id", <nvidia OpenCL id>]  (pin GPU, drop iGPU)
    Returns (extra_flags, human_label).
    """
    # hashcat prints a "CUDA Info:" section header only when the CUDA backend
    # actually initialized devices. The OpenCL platform is *named* "NVIDIA CUDA",
    # so we must match the section header, not a bare "CUDA" substring.
    cuda_ok = bool(re.search(r"^CUDA Info", devices_txt, re.M)) and \
              "Failed to initialize NVIDIA RTC" not in devices_txt
    if cuda_ok:
        return ["--cuda-only"], "CUDA backend"
    # CUDA unusable -> find the backend device id whose Name is the NVIDIA GPU.
    nvidia_id, cur = None, None
    for line in devices_txt.splitlines():
        m = re.search(r"Backend Device ID #0*(\d+)", line)
        if m:
            cur = m.group(1)
        elif cur and "Name" in line and re.search(r"NVIDIA|GeForce|RTX", line, re.I):
            nvidia_id = cur
            break
    if nvidia_id:
        return ["--device-id", nvidia_id], f"OpenCL backend (device {nvidia_id})"
    return [], "OpenCL backend (auto-select)"


def run_bench(hc, backend_flags):
    out_csv = os.path.join(RESULTS_DIR, "attacker_throughput.csv")
    cmd = [sys.executable, os.path.join(HERE, "run_attacker_bench.py"),
           "--hashcat", hc,
           "--iso", os.path.join(HERE, "iso_latency.json"),
           "--vram-sweep",
           "--out", out_csv] + backend_flags
    rc, _ = run(cmd, cwd=HERE)
    return os.path.exists(out_csv), out_csv


def write_meta(hc, gpu_name, backend_label="unknown"):
    meta = {
        "exp": "A1",
        "hashcat_version": HC_VERSION,
        "gpu": gpu_name,
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "timestamp_local": time.strftime("%Y-%m-%d %H:%M:%S"),
        "workload": "hashcat default",
        "backend": backend_label,
        "argon2_mode": 34000,
        "note": "H/s via hashcat --speed-only at OWASP + iso-latency params; "
                "native GPU Argon2 mode 34000; NVIDIA GPU pinned, iGPU excluded.",
    }
    with open(os.path.join(RESULTS_DIR, "run_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    return meta


def zip_results():
    zpath = os.path.join(HERE, "RESULTS_BRING_BACK.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _, files in os.walk(RESULTS_DIR):
            for fn in files:
                fp = os.path.join(root, fn)
                z.write(fp, os.path.relpath(fp, HERE))
        if os.path.exists(LOG_PATH):
            z.write(LOG_PATH, os.path.basename(LOG_PATH))
    return zpath


def print_pasteback(out_csv, meta):
    banner("COPY EVERYTHING BETWEEN THE 8<---- LINES AND PASTE IT BACK TO CLAUDE")
    say("-----8<----- EXP-A1 RESULTS -----8<-----")
    say("# run_meta: " + json.dumps(meta))
    say("# attacker_throughput.csv:")
    with open(out_csv, encoding="utf-8") as f:
        say(f.read().rstrip())
    say("# devices:")
    dev = os.path.join(RESULTS_DIR, "attacker_devices.txt")
    if os.path.exists(dev):
        for ln in open(dev, encoding="utf-8", errors="replace"):
            if any(k in ln for k in ("Name", "Backend Device", "Processor", "Memory", "Version")):
                say("  " + ln.rstrip())
    say("-----8<----- END -----8<-----")


def finish(ok, zpath=None):
    banner("DONE" if ok else "STOPPED -- read the message above")
    if ok:
        say("Send the results back to Claude (either is enough; both is best):")
        say("  1) copy-paste the block printed above (between the -----8<----- markers), OR")
        say(f"  2) the file:  {zpath}")
    say(f"\nFull log: {LOG_PATH}")
    say("If anything went wrong, send me bootstrap_log.txt and I'll diagnose it.")
    _log_fh.flush()
    return 0 if ok else 1


# --------------------------------------------------------------------------- #

def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    banner("EXP-A1 bootstrap -- attacker GPU throughput at deployed params")
    say(f"working dir : {HERE}")
    say(f"python      : {sys.version.split()[0]}  ({platform.platform()})")

    # ---- Step 0: GPU ------------------------------------------------------- #
    banner("Step 0/5  --  checking the NVIDIA GPU")
    smi = find_nvidia_smi()
    gpu_name = "unknown"
    if smi:
        rc, txt = run([smi, "--query-gpu=name,driver_version,memory.total",
                       "--format=csv,noheader"])
        if rc == 0 and txt.strip():
            gpu_name = txt.strip().splitlines()[0]
            say(f"GPU: {gpu_name}")
    else:
        say("nvidia-smi not found. If the NVIDIA driver is installed this can still be OK")
        say("(hashcat re-checks next). If hashcat finds no GPU, install the driver:")
        say("  https://www.nvidia.com/download/index.aspx   (GeForce RTX 4060)")

    # ---- Step 1: python deps ---------------------------------------------- #
    banner("Step 1/5  --  installing Python packages (bcrypt, argon2-cffi, py7zr)")
    if not pip_install(["bcrypt", "argon2-cffi", "py7zr"]):
        say("\n!! pip install failed. Need internet + a Python that has pip.")
        say("   Try manually in a terminal:  py -m pip install bcrypt argon2-cffi py7zr")
        return finish(False)

    # ---- Step 2: hashcat --------------------------------------------------- #
    banner(f"Step 2/5  --  downloading portable hashcat {HC_VERSION}")
    if not download():
        say(f"\n!! Could not download hashcat automatically.")
        say(f"   Download this in a browser:\n     {HC_URLS[0]}")
        say(f"   save it into THIS folder, then run again:\n     {HERE}")
        return finish(False)
    say(f"\n-- extracting hashcat {HC_VERSION} --")
    if not extract():
        say("\n!! Could not extract the .7z automatically.")
        say("   Install 7-Zip (https://www.7-zip.org/), right-click the .7z ->")
        say("   7-Zip -> 'Extract Here', then run this script again.")
        return finish(False)
    hc = find_hashcat()
    if not hc:
        say("\n!! hashcat.exe not found after extraction.")
        say("   This almost always means Windows Defender QUARANTINED it")
        say("   (hashcat is flagged as a hacktool -- it is safe, this is a false positive).")
        say("   Fix: Windows Security > Virus & threat protection > Manage settings >")
        say("        Exclusions > Add an exclusion > Folder > select THIS folder:")
        say(f"        {HERE}")
        say("   then run this script again.")
        return finish(False)
    if os.name != "nt":
        # py7zr does not preserve the executable bit; hashcat.bin needs +x on Linux.
        try:
            os.chmod(hc, 0o755)
        except OSError as e:
            say(f"  [warn] could not chmod +x {hc}: {e}")
    say(f"hashcat: {hc}")

    # ---- Step 3: hashcat sees the GPU ------------------------------------- #
    banner("Step 3/5  --  checking hashcat can see the GPU")
    has_nvidia, dev_txt = hashcat_devices(hc)
    if not has_nvidia:
        say("\n!! hashcat did not report an NVIDIA GPU (device dump above).")
        say("   Install/repair the NVIDIA driver, then run again:")
        say("     https://www.nvidia.com/download/index.aspx   (GeForce RTX 4060)")
        return finish(False)
    say("NVIDIA GPU is visible to hashcat. Good.")

    # Decide which backend to actually use. If the CUDA SDK/NVRTC is missing,
    # hashcat can only run via OpenCL, and forcing --backend-ignore-opencl would
    # make every measurement NaN (the original failure). Pin the NVIDIA device.
    backend_flags, backend_label = backend_strategy(dev_txt)
    say(f"backend selected: {backend_label}  (flags: {' '.join(backend_flags) or 'none'})")
    if "OpenCL" in backend_label:
        say("note: CUDA SDK/NVRTC not usable, so measuring via OpenCL on the NVIDIA GPU.")
        say("      That is a valid attacker number; for full-speed native CUDA Argon2")
        say("      (mode 34000) you would install the CUDA Toolkit. OpenCL still covers")
        say("      bcrypt/PBKDF2/scrypt; Argon2 may be NaN under OpenCL on some builds.")

    # ---- Step 4: benchmark ------------------------------------------------- #
    banner("Step 4/5  --  running the benchmark  (LONG part: ~20-60 min)")
    say("Tests bcrypt / PBKDF2 / scrypt / Argon2id at OWASP + iso-latency params,")
    say("plus a memory sweep. The FIRST run of each hash type compiles a GPU kernel")
    say("(can take a couple of minutes) -- normal, do not close the window.")
    ok, out_csv = run_bench(hc, backend_flags)
    if not ok:
        say("\n!! benchmark did not produce the output CSV. Check the log for hashcat errors.")
        return finish(False)

    # ---- Step 5: package --------------------------------------------------- #
    banner("Step 5/5  --  packaging results")
    meta = write_meta(hc, gpu_name, backend_label)
    zpath = zip_results()
    say(f"zipped: {zpath}")
    print_pasteback(out_csv, meta)
    return finish(True, zpath)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        say("\ninterrupted.")
        sys.exit(1)
    except Exception:
        say("\n!! unexpected error:\n" + traceback.format_exc())
        say(f"Send me the log: {LOG_PATH}")
        sys.exit(1)
