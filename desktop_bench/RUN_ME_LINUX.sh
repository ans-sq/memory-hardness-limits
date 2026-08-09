#!/usr/bin/env bash
# ===================================================================
#  EXP-A1 consumer-GPU runner for a rented Linux GPU box
#  (vast.ai / runpod / any Linux host with an NVIDIA GPU + CUDA).
#
#  Usage:  bash RUN_ME_LINUX.sh
#  It finds python3 and launches bootstrap.py in this folder, which
#  downloads hashcat, installs the pip deps, runs the benchmark, and
#  writes RESULTS_BRING_BACK.zip.
# ===================================================================
set -u
cd "$(dirname "$0")"

echo "== EXP-A1 cloud runner =="
echo "-- GPU --"
nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader 2>/dev/null \
    || echo "  (nvidia-smi not found; bootstrap will re-check via hashcat)"

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
    echo "!! No python3 found. Use a CUDA/PyTorch image that ships Python 3,"
    echo "   or:  apt-get update && apt-get install -y python3 python3-pip"
    exit 1
fi
echo "python: $PY"

# Some minimal images lack pip; make sure it is importable.
"$PY" -m pip --version >/dev/null 2>&1 || "$PY" -m ensurepip --upgrade >/dev/null 2>&1 || true

"$PY" bootstrap.py
rc=$?

echo
echo "===== Script finished (exit $rc). ====="
echo "Fetch  RESULTS_BRING_BACK.zip  from this folder, or copy the block"
echo "printed between the -----8<----- markers above, and send it to Claude."
exit $rc
