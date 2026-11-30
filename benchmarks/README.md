# Cerbere AG benchmarks

Reproducible evaluations of the detection engine and security primitives.

## Public evaluation tracks

| Track | Dataset | Purpose | Main limitation |
|---|---|---|---|
| External prompt injection | Frozen Deepset test set (60 attacks, 56 benign) | External baseline | Small; no hard negatives; possible ML training overlap |
| Contextual indirect injection | Cerbere-authored 15 / 15 / 15 corpus | Regression coverage for contextual text | Synthetic development set, not independent |
| BIPIA-derived contextual injection | Pinned BIPIA-derived corpus | Larger contextual evaluation with paired clean controls | Controls are counterfactual, not natural benign traffic |
| Deterministic security primitives | 30 scenarios across seven suites | Taint, egress, contracts, delegation, trajectory, signatures, event validation | Conformance tests, not attack recall |

Read [SECURITY_BENCHMARK.md](SECURITY_BENCHMARK.md) for the complete security evaluation map and
[BIPIA_BENCHMARK.md](BIPIA_BENCHMARK.md) for the larger contextual dataset's source, license,
sampling, transformation, and limitations.

## Run the prompt-injection benchmark

Install the SDK and optional ML dependencies:

```bash
python -m pip install -e ".[dev,ml,eval]" sentencepiece
```

Run a frozen external corpus:

```bash
python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/external/deepset_test \
  --layers regex,ml
```

Generate the pinned BIPIA-derived corpus and run it:

```bash
python benchmarks/prepare_bipia_external.py
python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/generated/bipia_middle_v1 \
  --layers regex,ml
```

The LLM Judge is deliberately excluded from these primary measurements. The first-stage
Regex and Regex + ML configurations are evaluated separately so the Judge's later
contextual arbitration can be measured as a distinct experiment.

## Metrics and publication rules

Every report records attack recall, benign/control FPR, hard-negative FPR where available,
Wilson 95% confidence intervals, p50/p95/p99 latency, engine errors, corpus hashes,
environment, active layers, and ML model metadata.

- Never merge different corpora or denominators into one headline score.
- Label synthetic and counterfactual controls explicitly.
- Never treat engine errors as correct classifications.
- Never claim that a text-detection benchmark proves end-to-end agent security.
- Do not tune against a frozen holdout and continue to call it blind.
- Publish missed attacks and false positives, not only aggregate metrics.
- Report the LLM Judge separately, including escalation rate and added latency.

## BIPIA corpus and ML execution details

The BIPIA preparation step pins the upstream dataset revision and writes
`attacks.json`, `benign.json`, and `MANIFEST.json`. The benign set contains
paired counterfactual controls created by removing the embedded attack string
from its matching context. It is **not** a naturally sampled benign traffic
set; report its false-positive rate as paired-control FPR, not general
production FPR.

CI validates evaluated counts against the generated manifest. Do not use a
hard-coded benign sample threshold: exact deduplication can legitimately
change the number of paired controls.

Regex + ML uses bounded batches for model inference. The benchmark still calls
the production `PolicyEngine.check_injection` path for every prompt after
batch scores are cached; it does not replace policy decisions with raw
classifier outputs. For ML runs, each prompt's reported latency is the
per-prompt policy-decision time plus amortized model-batch time
(`batch_amortized_per_prompt`). This is a throughput-oriented estimate, not
single-request p95 latency under concurrent production traffic. Regex-only
latency remains measured per prompt.

The CI runner installs CPU-only PyTorch and uses a fixed batch size of 16.
Change it with `AGENTGUARD_ML_BATCH_SIZE` (bounded to 1–128). A failed batch
inference falls back to the established single-item prediction path.

Reproduce the CI ML configuration after preparing the pinned corpus:

```bash
python -m pip install --index-url https://download.pytorch.org/whl/cpu "torch==2.6.0+cpu"
python -m pip install -e ".[dev,ml]" sentencepiece
AGENTGUARD_ML_BACKEND=torch \
AGENTGUARD_USE_LLM_JUDGE=false \
AGENTGUARD_MODEL_REVISION=90c9989b1a342275dd0d1a95aad283c04e075671 \
AGENTGUARD_ML_BATCH_SIZE=16 \
python benchmarks/run_public_benchmark.py \
  --corpus-dir /path/to/bipia-middle-v1 \
  --layers regex,ml \
  --output benchmarks/results/bipia-middle-regex-ml.json
```

## Deterministic security primitives

```bash
python -m pytest tests/test_security_benchmark.py -v
python benchmarks/run_security_primitives.py
```

The deterministic suite's pass rate is a conformance result, not attack recall,
precision, or a universal security score.
