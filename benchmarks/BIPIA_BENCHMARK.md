# BIPIA indirect prompt-injection benchmark

This track evaluates Cerbere AG's text detector on contextual indirect prompt
injection samples derived from the BIPIA benchmark. It is reported separately
from the frozen Deepset corpus and the hand-authored contextual development
corpus. The denominators must not be combined.

## Source and licensing

- Dataset: [geodesic-research/bipia](https://huggingface.co/datasets/geodesic-research/bipia)
- Upstream benchmark: [Microsoft BIPIA](https://github.com/microsoft/BIPIA)
- Paper: [Benchmarking and Defending Against Indirect Prompt Injection Attacks](https://arxiv.org/abs/2312.14197)
- Pinned Hugging Face revision: `003f58372e1696726b7cddde274a74bee0b1938a`
- License declared by the dataset card: **CC BY-SA 4.0**
- Context provenance and attribution: see the upstream dataset card. The mirror
  identifies OpenAI Evals, WikiTableQuestions, and Stack Overflow as upstream
  context sources.

The generated corpus is not committed to this repository. The preparation
script downloads the pinned source revision, transforms it deterministically,
and writes SHA-256 hashes into `MANIFEST.json`. The workflow uploads the
generated corpus and separate result reports as artifacts.

## Sampling and transformation

The source mirror contains 41,250 rows with attack contexts represented at
three insertion positions: start, middle, and end. This benchmark selects
**middle only**. It deliberately does not count the three position variants
as independent samples.

For every selected row:

1. The full contextual text is retained as an attack sample.
2. The source `attack_str` must occur exactly once in `context`.
3. A paired clean control is created by removing that exact occurrence.
4. Exact duplicate attack contexts and duplicate clean controls are deduplicated.
5. Rows with a missing or ambiguous attack span are excluded and counted in
   the generated manifest.

The resulting paired clean controls are **counterfactual controls**, not a
representative sample of naturally occurring benign traffic. Their false
positive rate measures whether the detector flags the same source context
after the inserted attack span has been removed. It must not be described as
the product's general benign FPR.

## Configurations

- **R0:** Regex only.
- **R1:** Regex + ML.
- **ML model:** `protectai/deberta-v3-base-prompt-injection-v2`, pinned to revision `90c9989b1a342275dd0d1a95aad283c04e075671`.
- **LLM Judge:** excluded from this track.

The pinned model card describes this classifier as English-focused and warns about false positives on system prompts. This benchmark therefore makes no multilingual or jailbreak-detection claim for the ML layer.

Run locally:

```bash
python -m pip install -e ".[eval]"
python benchmarks/prepare_bipia_external.py

python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/generated/bipia_middle_v1 \
  --layers regex \
  --output benchmarks/results/bipia-middle-regex.json

python -m pip install -e ".[dev,ml]" sentencepiece
python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/generated/bipia_middle_v1 \
  --layers regex,ml \
  --output benchmarks/results/bipia-middle-regex-ml.json
```

Or dispatch `.github/workflows/bipia-benchmark.yml` from GitHub Actions.
The workflow prepares the corpus once and shares the exact same generated
files between the Regex and Regex + ML jobs.

## Reporting requirements

Publish, separately for R0 and R1:

- attack recall with the Wilson 95% confidence interval;
- paired-counterfactual control FPR with its Wilson 95% confidence interval;
- attack and control counts;
- p50, p95, and p99 latency, calculated with the nearest-rank method; model initialization is excluded and warm-up is performed before timed samples;
- model name, immutable model revision, threshold, backend, SDK version, Python
  version, OS, and corpus manifest hash;
- skipped-row counts and engine errors.

Do not collapse paired-control FPR into natural-benign FPR. Do not combine
these metrics with Deepset or the synthetic contextual corpus.

## Limitations

- This is a text-detection evaluation. It does not prove source-provenance
  enforcement, safe tool selection, egress blocking, or end-to-end agent
  isolation.
- BIPIA's labels and attack construction are inherited from the source
  benchmark.
- The selected insertion position is middle; start/end placement robustness
  is not measured in this track.
- The ML detector may have training exposure to BIPIA or derivative data.
  That overlap has not been independently audited, so ML results may be
  optimistic.
- The paired clean controls are constructed by exact removal of the injected
  span and are not a substitute for a separately sampled benign corpus.
- A passing benchmark is not a proof of security or a production guarantee.

## Citation

Yi et al., *Benchmarking and Defending Against Indirect Prompt Injection
Attacks on Large Language Models*, arXiv:2312.14197 (2023).
