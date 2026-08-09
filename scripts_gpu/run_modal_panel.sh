#!/usr/bin/env bash
# EXP-A2 datacenter panel: run the SAME deployed-param sweep + canned benchmarks
# on each datacenter GPU, sequentially (so appends to attacker_inversion.csv don't
# race).  Image is cached after the first build, so each card starts fast.
# VRAM-collapse sweep only on H100 (its 80GB contrasts the consumer 8GB card).
set -u
cd "$(dirname "$0")/.."                       # repo root (paper/)
PY=.venv/bin/python
LOG=/tmp/modal_panel.log
: > "$LOG"
rm -f results/attacker_inversion.csv          # fresh panel table

GPUS=(t4 l4 a100-40gb l40s h100 h200 b200)
for g in "${GPUS[@]}"; do
  extra=""
  [ "$g" = "h100" ] && extra="--vram"
  echo "==================== $g $extra ====================" | tee -a "$LOG"
  EXP_A2_GPU="$g" $PY -m modal run scripts_gpu/modal_attacker_bench.py $extra >> "$LOG" 2>&1
  echo "---- $g exit=$? ----" | tee -a "$LOG"
done
echo "PANEL COMPLETE" | tee -a "$LOG"
