# Manuscript v2 (arXiv-Ready LaTeX Source)

This directory contains the self-contained, verified LaTeX source for v2 of
*Right Intent, Malicious Action: Intent-Bound Authorization for Model Context
Protocol Tool Calls* (`arXiv:2612.03586`). It compiles with `pdflatex` +
`bibtex` with zero errors, zero undefined references, and zero overfull hboxes.

## Updating Tables After Running GPU Benchmarks

From the repository root on a GPU machine with Ollama running:

```bash
# 1. Pull models if not already cached
ollama pull qwen2.5:3b && ollama pull llama3.1:8b && ollama pull gemma4:latest

# 2. Run decoupled E3 (manifest & operational-profile strategies, 3 reps)
npm run experiment:e3 -- --strategies manifest,profile --reps 3 --models qwen2.5:3b,llama3.1:8b,gemma4:latest

# 3. Run end-to-end AgentDojo E7 (97 clean tasks + 151 standard & adaptive sessions)
npm run experiment:e7 -- --models qwen2.5:3b,llama3.1:8b,gemma4:latest

# 4. Regenerate summaries and LaTeX tables
npm run analyze

# 5. Copy updated tables into this bundle and rebuild the PDF
cp experiments/results/generated/e3-decoupled-table.tex docs/paper-v2/generated/
cp experiments/results/generated/e7-table.tex docs/paper-v2/generated/
(cd docs/paper-v2 && pdflatex main.tex && bibtex main && pdflatex main.tex && pdflatex main.tex)
```

Before uploading to arXiv, also update the E3/E7 prose paragraphs in Section VI
and remove the pending-GPU note in Section VII (*Limitations*) of `main.tex`.
Then package the arXiv upload archive:

```bash
tar -czf arxiv-v2.tar.gz -C docs/paper-v2 \
  00README.json IEEEtran.bst IEEEtran.cls main.tex main.bbl references.bib generated
```
