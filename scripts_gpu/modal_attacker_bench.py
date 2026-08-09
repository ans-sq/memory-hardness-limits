"""
modal_attacker_bench.py -- EXP-A2: datacenter-accelerator throughput for the
hardware-inversion datapoint, measured the SAME way as the desktop (EXP-A1).

Why a rewrite: the inversion argument only holds if the datacenter card is
measured like the consumer card -- hashcat 7.1.2, at the DEPLOYED OWASP/iso-
latency parameters via `--speed-only`, native GPU Argon2 (mode 34000).  Canned
`hashcat -b` numbers (bcrypt cost-5, etc.) are exactly the conflation the paper
debunks, so we run the real EXP-A1 sweep here too AND, separately, the canned
fast-hash benchmarks (MD5/NTLM/SHA/bcrypt-cost5) -- the modes the public
consumer-GPU tables quote -- so one card shows both the apples-to-apples number
and the canned-vs-deployed bcrypt gap.

Usage (laptop; modal profile already linked):
    python -m modal run scripts_gpu/modal_attacker_bench.py --gpu t4 --light   # cheap validation (~$0.05)
    python -m modal run scripts_gpu/modal_attacker_bench.py --gpu a100-40gb    # full deployed+canned
    python -m modal run scripts_gpu/modal_attacker_bench.py --gpu h100 --vram  # + VRAM-collapse sweep

Writes (per card): results/datacenter_<gpu>.csv  (raw throughput rows),
                   results/datacenter_<gpu>_device.txt,
and appends per-mode rows to results/attacker_inversion.csv. Per-second billed.
"""
import csv
import io
import os
import re
import time

import modal

HC_VER = "7.1.2"
HC_URL = f"https://github.com/hashcat/hashcat/releases/download/v{HC_VER}/hashcat-{HC_VER}.7z"
HC_BIN = f"/opt/hashcat-{HC_VER}/hashcat.bin"
# CUDA base image tag.  Default 12.4.1; bump to 12.8.x (EXP_A2_CUDA=12.8.1) for
# Blackwell (B200/sm_100), which 12.4's NVRTC cannot JIT-compile hashcat kernels for.
_CUDA = os.environ.get("EXP_A2_CUDA", "12.4.1")

image = (
    # devel (NOT runtime) so libnvrtc ships in the image -- hashcat's CUDA backend
    # JIT-compiles its kernels with NVRTC; the runtime image lacks it and hashcat
    # then reports "No CUDA compatible platform found". libcuda (driver) is injected
    # by modal at run time.
    modal.Image.from_registry(f"nvidia/cuda:{_CUDA}-devel-ubuntu22.04", add_python="3.11")
    .apt_install("wget", "p7zip-full")
    .run_commands(
        f"wget -q {HC_URL} -O /opt/hc.7z",
        "cd /opt && 7z x -y hc.7z >/dev/null",
        f"chmod +x {HC_BIN} && {HC_BIN} --version",
    )
    .pip_install("bcrypt", "argon2-cffi")
)
app = modal.App("password-hashing-inversion", image=image)

# my key -> modal gpu string
GPU = {"t4": "T4", "l4": "L4", "a10g": "A10G", "l40s": "L40S",
       "a100": "A100-40GB", "a100-40gb": "A100-40GB", "a100-80gb": "A100-80GB",
       "h100": "H100", "h200": "H200", "b200": "B200"}
USD_PER_HR = {"T4": 0.59, "L4": 0.80, "A10G": 1.10, "L40S": 1.95,
              "A100-40GB": 2.10, "A100-80GB": 2.50, "H100": 3.95,
              "H200": 4.54, "B200": 6.25}

# modal 1.2.6 Function has no .with_options(gpu=...), so the GPU for THIS run is
# bound at import from an env var; launch one `modal run` per card (the image is
# cached after the first build, so each subsequent card starts fast):
#     EXP_A2_GPU=h100 python -m modal run scripts_gpu/modal_attacker_bench.py
_RAW = os.environ.get("EXP_A2_GPU", "t4")
_GPU = GPU.get(_RAW.lower(), _RAW)

# Canned INT32/bitwise-bound fast hashes that the public inversion tables quote.
CANNED = {0: "MD5", 1000: "NTLM", 100: "SHA1", 1400: "SHA2-256",
          1700: "SHA2-512", 3200: "bcrypt-cost5-canned"}

MULT = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}
SPEED_STAR = re.compile(r"Speed\.#\*\.*:\s*([\d.]+)\s*([kMGT]?)H/s")
SPEED_DEV = re.compile(r"Speed\.#\d+\.*:\s*([\d.]+)\s*([kMGT]?)H/s")


def _canned_hps(mode):
    import subprocess
    r = subprocess.run([HC_BIN, "-b", "-m", str(mode), "--quiet", "--backend-ignore-opencl"],
                       capture_output=True, text=True, timeout=600)
    txt = r.stdout + r.stderr
    m = SPEED_STAR.search(txt)
    if m:
        return float(m.group(1)) * MULT[m.group(2)]
    per = SPEED_DEV.findall(txt)
    return sum(float(v) * MULT[u] for v, u in per) if per else float("nan")


@app.function(gpu=_GPU, timeout=1800, retries=0)
def bench(gpu_label, script_text, iso_text, do_iso, do_vram, canned_modes):
    import subprocess
    with open("/tmp/run_attacker_bench.py", "w") as f:
        f.write(script_text)
    with open("/tmp/iso.json", "w") as f:
        f.write(iso_text)

    out = {"gpu": gpu_label}
    info = subprocess.run([HC_BIN, "-I"], capture_output=True, text=True)
    out["device_info"] = info.stdout + info.stderr
    ver = subprocess.run([HC_BIN, "--version"], capture_output=True, text=True)
    out["hashcat_version"] = ver.stdout.strip()
    print(f"[{gpu_label}] hashcat {out['hashcat_version']}")
    print("--- hashcat -I ---")
    print(out["device_info"][:2000])
    for label, c in [("nvidia-smi -L", ["nvidia-smi", "-L"]),
                     ("cuda/nvrtc libs", ["bash", "-c",
                      "ldconfig -p | grep -iE 'libcuda|libnvrtc' || echo NONE"])]:
        try:
            d = subprocess.run(c, capture_output=True, text=True, timeout=60)
            print(f"--- {label} ---\n{(d.stdout + d.stderr).strip()[:1200]}")
        except Exception as e:
            print(f"--- {label} failed: {e}")

    # --- deployed-param sweep: the SAME EXP-A1 code as the desktop ---
    cmd = ["python3", "/tmp/run_attacker_bench.py", "--hashcat", HC_BIN,
           "--cuda-only", "--out", "/tmp/out.csv"]
    if do_iso:
        cmd += ["--iso", "/tmp/iso.json"]
    if do_vram:
        cmd += ["--vram-sweep"]
    print("RUN:", " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, cwd="/tmp")
    print(r.stdout[-4000:])
    if r.stderr.strip():
        print("STDERR:", r.stderr[-2000:])
    try:
        out["throughput_csv"] = open("/tmp/out.csv").read()
    except Exception as e:
        out["throughput_csv"] = f"# ERROR reading out.csv: {e}\n"

    # --- canned fast-hash benchmarks (the public inversion-table modes) ---
    out["canned"] = {}
    for mode in canned_modes:
        name = CANNED.get(mode, str(mode))
        try:
            hps = _canned_hps(mode)
        except Exception as e:
            hps = float("nan")
            print(f"  canned {name} FAILED: {e}")
        out["canned"][name] = hps
        print(f"  canned {name:20s} {hps:,.0f} H/s")
    return out


def _save(res, gpu_key):
    here = os.path.dirname(os.path.abspath(__file__))
    results = os.path.join(here, "..", "results")
    os.makedirs(results, exist_ok=True)
    gpu = res["gpu"]
    rate = USD_PER_HR.get(gpu, float("nan"))

    # 1) raw throughput rows for this card
    tpath = os.path.join(results, f"datacenter_{gpu_key}.csv")
    with open(tpath, "w") as f:
        f.write(res.get("throughput_csv", ""))
    with open(os.path.join(results, f"datacenter_{gpu_key}_device.txt"), "w") as f:
        f.write(res.get("device_info", ""))

    # 2) append normalized rows to the inversion table
    inv = os.path.join(results, "attacker_inversion.csv")
    new = not os.path.exists(inv)
    rows = []
    # deployed rows: OWASP-labelled cells from the sweep
    try:
        rdr = csv.DictReader(io.StringIO(res.get("throughput_csv", "")))
        for row in rdr:
            if row.get("label") == "OWASP":
                hps = float(row["total_hps"]) if row["total_hps"] not in ("", "nan") else float("nan")
                rows.append(["datacenter", gpu, rate, "deployed-owasp",
                             row["scheme"], row["mode"], hps,
                             (hps / rate) if rate == rate else float("nan")])
    except Exception as e:
        print("[warn] could not parse throughput for inversion table:", e)
    # canned rows
    for name, hps in res.get("canned", {}).items():
        rows.append(["datacenter", gpu, rate, "canned", name, "", hps,
                     (hps / rate) if rate == rate else float("nan")])

    with open(inv, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["platform", "gpu", "usd_per_hr", "kind", "name", "mode",
                        "hps", "hps_per_usd_hr"])
        w.writerows(rows)
    print(f"\nwrote {tpath}")
    print(f"appended {len(rows)} rows to {inv}")
    return rate


@app.local_entrypoint()
def main(light: bool = False, vram: bool = False):
    here = os.path.dirname(os.path.abspath(__file__))
    script_text = open(os.path.join(here, "run_attacker_bench.py")).read()
    iso_text = open(os.path.join(here, "..", "results", "iso_latency.json")).read()

    do_iso = not light
    canned_modes = [0, 3200] if light else list(CANNED.keys())
    modal_gpu = _GPU
    key = _RAW.lower()
    rate = USD_PER_HR.get(modal_gpu, float("nan"))
    print(f"=== EXP-A2 on {modal_gpu} (~${rate}/hr)  light={light} vram={vram} ===")

    t0 = time.time()
    res = bench.remote(modal_gpu, script_text, iso_text, do_iso, vram, canned_modes)
    wall = time.time() - t0
    _save(res, key)

    est = wall / 3600.0 * rate
    print(f"\n--- {modal_gpu} canned H/s (per $/hr) ---")
    for name, hps in res.get("canned", {}).items():
        per = hps / rate if rate else float("nan")
        print(f"  {name:22s} {hps:16,.0f}   {per:14,.0f} H/s per $/hr")
    print(f"\nwall={wall:.0f}s  est. UPPER-BOUND cost this run ~= ${est:.2f} "
          f"(includes cold start; real billed time is lower -- check modal dashboard)")
