# LaTeX (IEEE Access) build

`main.pdf` is the IEEE Access-formatted manuscript, generated with the official
`ieeeaccess.cls` (which wraps `IEEEtran`): Access front matter (`\history`, `\doi`,
`\address`, `\corresp`, INDEX TERMS), two-column body, numbered references, `\EOD`
end-of-document marker. The `\doi`/`\history` values are template placeholders that
IEEE production staff fill in on acceptance.

## How it stays in sync with the Word version

`build_latex.py` does **not** hard-code any number. It imports `load_stats()` and the
`REFS` list from `../experiments/build_manuscript.py` — the exact same data layer the
`.docx` build uses — so every figure, table value, B*, CI, and citation is pulled from
the result CSVs at build time. Re-run after the experiments change and the LaTeX and
Word versions move together; neither can drift.

## Build

```bash
./build.sh          # regenerate main.tex from CSVs, compile main.pdf (2 passes)
```

or manually:

```bash
python3 build_latex.py
pdflatex main.tex && pdflatex main.tex   # 2nd pass resolves \cite / \ref
```

No `bibtex` step: references are emitted as a manual `thebibliography` (numbered to
match the `.docx`).

IEEE numbers references in order of first citation. After adding or moving a citation,
run `python3 reorder_refs.py --write` (it reads the generated `main.tex` and rewrites the
`REFS` list in `../experiments/build_manuscript.py`), then rebuild both versions. The prose
lives in both generators, so every text change must be made in `build_latex.py` and in
`../experiments/build_manuscript.py`.

## Files

- `build_latex.py`   — generator (prose + tables + bibliography, numbers from CSVs)
- `main.tex`         — generated; do not edit by hand (edits are overwritten)
- `main.pdf`         — compiled output (14 pp., two-column IEEE Access)
- `ieeeaccess.cls`   — official IEEE Access class (wraps IEEEtran)
- `IEEEtran.cls`     — IEEE base class (V1.8b, from CTAN `IEEEtran`)
- `images/`          — Access header logos + bullet required by `ieeeaccess.cls`
- `overleaf_ieee_access.zip` — self-contained Overleaf project (main.tex + both
  .cls + images/ + the 8 figure PNGs copied in; `\graphicspath` searches both
  `../figures/` and `figures/`, so the same main.tex compiles in either layout).
  Upload via Overleaf "New Project → Upload Project". Regenerate after a data
  change: rebuild, then re-copy main.tex + changed PNGs into the zip.

House style: hyphens join words only. The generator's `dedash()` step renders every
grammatical em-dash as a comma at build time, so the source prose can keep `---` while
the output never uses a dash for grammar (numeric `--` ranges are preserved).

Figures are read from `../figures/` via `\graphicspath`; they are produced by
`../experiments/make_figures.py`, `exp_a2_inversion.py`, `exp_s2_sensitivity.py`,
and `exp_s3_roi.py` (the ROI / value-of-an-account figure, `fig_roi.png`).

Build dependency: run `experiments/exp_s3_roi.py` before either manuscript build —
it writes `results/roi_headroom.json` and `figures/fig_roi.png`, which the abstract,
the Two-Regime Cost Model section, and Results §VII-E read at build time (the ε is
grounded in the underground value of an account, so the crossover is reported across
the whole credential-value range, not only at the ε=$0.01 reference).

## Requirements

`pdflatex` plus packages: `ieeeaccess`/`IEEEtran` (bundled here), `spotcolor`,
`cite`, `microtype`, `amsmath`, `amssymb`, `graphicx`, `booktabs`, `tabularx`,
`array`, `url` (`hyperref` is loaded by `ieeeaccess.cls` itself — do not load it
again in the preamble).
