# GPU attacker-side scripts (EXP-A1 / EXP-A2)

These run on the **desktop with the NVIDIA GPU** and on **modal.com**, not the
laptop. They produce the attacker-throughput numbers (the per-guess cost `H` in
the two-regime cost model) that v1 entirely lacked. Copy the output CSVs back
into the laptop repo's `results/` for synthesis (EXP-S1).

## Why not `hashcat -b`?
hashcat's built-in benchmark uses *canned* parameters — e.g. bcrypt at **cost 5**,
not the deployed **cost 12**. That single conflation is the origin of the bogus
"RTX 4090 does 200k bcrypt H/s" figure (real ≈ 1.4k H/s at cost 12). So for the
real comparison we **generate hashes at the OWASP/RFC-9106 parameters** and use
`hashcat --speed-only`, which reports the true rate for those exact parameters.

## EXP-A1 — throughput on your GPU (`run_attacker_bench.py`)
Prereqs on the desktop:
- `hashcat` ≥ 6.2 (bcrypt/scrypt/PBKDF2) and ≥ 7.0 for Argon2 (`-m 70000`)
- `pip install bcrypt argon2-cffi`

Run:
```bash
python3 run_attacker_bench.py --hashcat $(which hashcat) \
        --iso ../results/iso_latency.json --vram-sweep \
        --out attacker_throughput.csv
```
Produces `attacker_throughput.csv` (H/s per scheme at OWASP + each iso-latency
point, plus a scrypt-N / Argon2-m sweep showing the **VRAM-bound collapse** of
memory-hard schemes) and `attacker_devices.txt` (GPU model + VRAM for provenance).

Notes:
- Argon2 mode 70000 is new/flaky; the script locally verifies each Argon2 hash is
  well-formed and flags any failure. If hashcat errors on 70000, report that — the
  maturity caveat is itself a paper result.
- scrypt at N=2¹⁵ needs ~32 MiB/instance, so the GPU can run only a limited number
  of parallel instances — that VRAM cap on parallelism is a finding, not a bug.

## EXP-A2 — the hardware inversion on a datacenter GPU (`modal_attacker_bench.py`)
Shows consumer GPU > $30k AI accelerator at INT32-bound hashing.
```bash
pip install modal && modal token new          # links your $30-credit account
modal run modal_attacker_bench.py --gpu a100   # ~minutes, well under $1
```
Runs hashcat's canned MD5/NTLM/bcrypt/SHA benchmarks on an A100/H100. Put the
numbers beside your desktop GPU's numbers in `results/attacker_inversion.csv`
(`platform, gpu, mode, hps, usd_per_hr`). Keep runs short — GPU time is billed
per second; do not loop.

## Reporting back
Copy to the laptop repo's `results/`:
- `attacker_throughput.csv`  (EXP-A1)
- `attacker_devices.txt`      (provenance)
- `attacker_inversion.csv`    (EXP-A2, hand-assembled from the modal run + desktop)
