# EXP-A1 on a rented RTX 4090 — cloud runbook (vast.ai / runpod)

This is the **easy path** that replaces the flaky local desktop run. You rent a
Linux box with an **RTX 4090** for ~1 hour (≈ $0.30–0.70/hr, so well under $1),
run the *same* benchmark, and bring back `RESULTS_BRING_BACK.zip`. A 4090 is the
card our "consumer beats datacenter" claim is actually about, so this is better
data than the 4060 was — and the CUDA toolkit is preinstalled, so the NVRTC
problem that broke the desktop simply doesn't happen.

---

## 1. Rent the box

Either provider works. **Pick a 4090 and a CUDA-capable image.**

**vast.ai** (cheapest):
1. Sign up, add a few dollars of credit.
2. Filter offers: **GPU = RTX 4090**, count 1.
3. Template/image: pick a **PyTorch** or **`nvidia/cuda:12.x-devel`** image (these
   include `nvcc`/NVRTC and Python 3). Avoid bare `runtime` images.
4. Rent it; open the **SSH** or **Jupyter terminal**.

**runpod** (very similar):
1. Deploy a **Community Cloud** Pod → **RTX 4090**.
2. Template: **RunPod PyTorch** (has Python + CUDA).
3. Connect → **Start a terminal**.

> Either way you want: 1× RTX 4090, a CUDA *devel* or PyTorch image, ~20 GB disk.

---

## 2. Get this folder onto the box

Easiest: upload **`desktop_bench.zip`** through the provider's file UI
(Jupyter: drag-drop; runpod: the file panel), then in the terminal:

```bash
cd ~            # or wherever you uploaded it
unzip desktop_bench.zip
cd desktop_bench
```

(If `unzip` is missing: `apt-get update && apt-get install -y unzip`.)

---

## 3. Run it

```bash
bash RUN_ME_LINUX.sh
```

That's it. It will: check the GPU, pip-install `bcrypt argon2-cffi py7zr`,
download portable hashcat 7.1.2, confirm the GPU, run the benchmark at the OWASP
/ iso-latency parameters + the VRAM sweep, and write the results. ~15–40 min;
the first run of each hash type compiles a kernel (slow once, normal).

Because the image has the CUDA toolkit, the script auto-selects the **CUDA
backend** — so you also get native-GPU **Argon2 (mode 34000)**, which the
OpenCL-only desktop path could not measure.

---

## 4. Bring the results back

When it finishes it prints a block between `-----8<-----` markers **and** writes
**`RESULTS_BRING_BACK.zip`** in this folder.

Send me **either**:
1. Copy-paste the `-----8<-----` block into our chat (no file transfer needed), **or**
2. Download `RESULTS_BRING_BACK.zip` (Jupyter/file panel → right-click → download).

Then **destroy/stop the instance** so it stops billing.

---

## If something breaks
Send me **`bootstrap_log.txt`** from this folder. Most likely snags on a fresh box:
- `python3`/`pip` missing → use a PyTorch/CUDA-devel image, or
  `apt-get install -y python3 python3-pip`.
- `hashcat -I` shows no GPU → you rented a CPU-only or wrong-image box; redeploy
  with a CUDA image.
- GitHub download blocked → tell me and I'll give you a mirror command.
