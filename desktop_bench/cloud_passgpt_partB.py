# ===================================================================
#  PART B -- PassGPT learned-generator candidate stream (EXP-G2)
#  Generates a ranked candidate list with the public PassGPT-10char model
#  and ships it back. Coverage against the held-out RockYou split is computed
#  on the laptop (keeps the corpus there; decouples GPU work from evaluation).
#
#  CAVEAT (recorded for the paper): the public PassGPT checkpoint was trained
#  on RockYou, so it may overlap our held-out target -> its curve is an
#  OPTIMISTIC bound on a learned generator, and is labelled as such.
# ===================================================================
import os, sys, subprocess, time, json, collections, zipfile

def sh(cmd): print("$", " ".join(cmd)); sys.stdout.flush(); return subprocess.run(cmd)
sh([sys.executable, "-m", "pip", "install", "-q", "--root-user-action=ignore", "transformers>=4.40", "torch"])

import torch
from transformers import GPT2LMHeadModel, RobertaTokenizerFast

MODEL = "javirandor/passgpt-10characters"
TARGET_SAMPLES = 12_000_000     # total samples to draw (freq = probability proxy)
KEEP_TOP       = 5_000_000      # unique candidates to keep, ranked by sample frequency
BATCH          = 8192           # sequences per generate() call
TIME_CAP_MIN   = 25             # wall-clock safety cap on generation

dev = "cuda" if torch.cuda.is_available() else "cpu"
print("device:", dev, "| torch", torch.__version__)
if dev == "cpu":
    print("[!] no CUDA visible -- PassGPT will be slow; make sure you are on the GPU box.")

tok = RobertaTokenizerFast.from_pretrained(
    MODEL, max_len=12, padding="max_length", truncation=True, do_lower_case=False,
    strip_accents=False, mask_token="<mask>", unk_token="<unk>", pad_token="<pad>",
    truncation_side="right")
model = GPT2LMHeadModel.from_pretrained(MODEL).to(dev).eval()
try:
    model = model.half()    # fp16 for speed on GPU
except Exception:
    pass
print("loaded PassGPT:", MODEL)

bos = tok.bos_token_id
freq = collections.Counter()
start = time.time(); drawn = 0
seed = torch.tensor([[bos]], device=dev)
with torch.no_grad():
    while drawn < TARGET_SAMPLES:
        g = model.generate(seed, do_sample=True, num_return_sequences=BATCH, max_length=12,
                           pad_token_id=tok.pad_token_id, bad_words_ids=[[bos]])
        for s in tok.batch_decode(g[:, 1:].tolist()):
            pw = s.split("</s>")[0].replace("<pad>", "").strip()
            if pw:
                freq[pw] += 1
        drawn += BATCH
        if drawn % (BATCH * 50) == 0:
            el = (time.time() - start) / 60
            print(f"  drawn {drawn:,} | unique {len(freq):,} | {el:.1f} min")
            if el > TIME_CAP_MIN:
                print("  hit time cap; stopping generation."); break

ranked = [pw for pw, _ in freq.most_common(KEEP_TOP)]
out_txt = "passgpt_candidates.txt"
with open(out_txt, "w") as f:
    f.write("\n".join(ranked))
meta = {"exp": "G2-passgpt", "model": MODEL, "device": dev,
        "samples_drawn": drawn, "unique_kept": len(ranked),
        "timestamp_local": time.strftime("%Y-%m-%d %H:%M:%S"),
        "caveat": "public PassGPT checkpoint trained on RockYou; possible overlap with held-out target -> optimistic bound."}
json.dump(meta, open("passgpt_meta.json", "w"), indent=2)
with zipfile.ZipFile("RESULTS_BRING_BACK_PASSGPT.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.write(out_txt); z.write("passgpt_meta.json")

print("\n-----8<----- PART B (PassGPT) RESULTS -----8<-----")
print("# meta:", json.dumps(meta))
print(f"# top-20 generated candidates (ranked by sample frequency):")
print("  " + ", ".join(ranked[:20]))
print("-----8<----- END PART B -----8<-----")
print(f"wrote {out_txt} ({len(ranked):,} ranked candidates) -> RESULTS_BRING_BACK_PASSGPT.zip")
print("Download RESULTS_BRING_BACK_5090.zip AND RESULTS_BRING_BACK_PASSGPT.zip, send both, then DESTROY the instance.")
