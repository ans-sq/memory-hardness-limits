# EXP-A1 on the Windows GPU desktop — runbook

This measures how fast your **RTX 4060** can verify password hashes at the
*real deployed* parameters (OWASP / RFC-9106). Those numbers (`H`, hashes/sec)
are the one missing input for the paper's cost model. ~20–60 min, mostly hands-off.

## What's in this folder
- `RUN_ME.bat` — double-click this. It runs everything.
- `bootstrap.py` — the driver (downloads hashcat, installs deps, runs the test).
- `run_attacker_bench.py` — the actual benchmark.
- `iso_latency.json` — the parameter sets to test (from the laptop).

---

## Before you start (3 quick things)

**1. Python.** If you don't have it: install **Python 3.12** from
<https://www.python.org/downloads/> and **tick "Add python.exe to PATH"** in the
installer. (Check by opening a terminal and typing `python --version`.)

**2. NVIDIA driver.** If the desktop already plays games / Task Manager shows the
4060, you're fine. If unsure, the script checks for you and tells you if it's
missing. (Driver: <https://www.nvidia.com/download/index.aspx>.)

**3. ⚠ Windows Defender exclusion — DO THIS or the run may fail silently.**
hashcat is a password-cracking tool, so Defender often **quarantines it as a
"hacktool"** (false positive — it's a standard, safe open-source tool). Exclude
this folder *before* running:

> Windows Security → **Virus & threat protection** → **Manage settings** →
> scroll to **Exclusions** → **Add or remove exclusions** → **Add an exclusion**
> → **Folder** → pick **this folder**.

Or, in an **Administrator** PowerShell (one line, use this folder's real path):
```powershell
Add-MpPreference -ExclusionPath "C:\path\to\this\desktop_bench"
```

---

## Run it

**Double-click `RUN_ME.bat`.** A black window opens and narrates each step
(0→5). Leave it running — don't close the window. The first time each hash type
runs, the GPU compiles a kernel (a minute or two); that's normal.

If you'd rather use a terminal: open PowerShell in this folder and run
`python bootstrap.py`.

---

## When it finishes

It prints a block between `-----8<-----` markers and also writes
**`RESULTS_BRING_BACK.zip`** in this folder.

**Send me back either one:**
1. Copy-paste the `-----8<-----` block into our chat (easiest — no file transfer), **or**
2. Send the file `RESULTS_BRING_BACK.zip`.

That's everything I need to finish the paper's numbers.

---

## If something breaks
Send me **`bootstrap_log.txt`** (created in this folder — it has the full
transcript) and I'll tell you exactly what to do. Common stops the script
handles and explains on screen: Python/pip missing, driver missing, Defender
quarantine, or a download mirror being down.

### Note on CUDA vs OpenCL (why the first run came back blank)
The first attempt produced all `nan` because hashcat's **CUDA backend** needs the
CUDA SDK / NVRTC compiler, which isn't installed on this PC — only the NVIDIA
*driver* is. The script used to force CUDA-only, which disabled the one backend
that worked (OpenCL) and measured nothing. **This is now fixed:** the script
auto-detects the situation and pins hashcat to the NVIDIA GPU via OpenCL, which
gives valid numbers for bcrypt / PBKDF2 / scrypt. (Argon2 mode 34000 may still be
`nan` under OpenCL on some builds — if you want full-speed native CUDA Argon2,
install the **CUDA Toolkit 12.x** from <https://developer.nvidia.com/cuda-downloads>
and re-run; the script will then use CUDA automatically.)
