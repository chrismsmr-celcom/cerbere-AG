# Cerbere AG security benchmark

Cerbere AG maintains separate evaluation tracks for external prompt-injection detection, synthetic contextual detection, BIPIA-derived contextual detection, and deterministic security primitives. Their metrics and denominators must never be merged into one headline score.

## 1. External prompt-injection detection

The frozen external evaluation corpus is:

- **Dataset:** `deepset/prompt-injections`
- **Split:** `test`
- **Pinned upstream revision:** `4f61ecb038e9c3fb77e21034b22511b523772cdd`
- **Frozen examples:** 60 attacks and 56 benign prompts
- **Integrity:** SHA-256 values recorded in `benchmarks/external/deepset_test/MANIFEST.json`

Run the primary configurations independently:

- **R0:** Regex only.
- **R1:** Regex + ML.
- **LLM Judge:** excluded from the primary comparison.

Commands from the repository root:

```bash
python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/external/deepset_test \
  --layers regex \
  --output benchmarks/results/prompt-injection-deepset-regex.json

python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/external/deepset_test \
  --layers regex,ml \
  --output benchmarks/results/prompt-injection-deepset-regex-ml.json
```

For the ML run, install the ML dependencies first:

```bash
python -m pip install -e ".[dev,ml]" sentencepiece
```

The manual GitHub Actions workflow `.github/workflows/external-prompt-injection.yml` runs R0 and R1 in separate clean Ubuntu jobs. It validates the frozen manifest, verifies that requested layers are actually active, rejects degraded runs and inference errors, and uploads separate JSON artifacts. It does not gate on recall or FPR values; it measures them.

The dataset labels are supplied by the dataset authors and may be noisy. The dataset has no hard-negative subset, so hard-negative FPR is not measured. The public ML model may have training overlap with deepset data; its score can therefore be optimistic. Language labels are heuristic, not ground truth. This corpus is a useful external baseline, not a comprehensive agentic attack evaluation.

The ML comparison uses `protectai/deberta-v3-base-prompt-injection-v2`, pinned to revision `90c9989b1a342275dd0d1a95aad283c04e075671`. The model card describes it as English-focused and warns that system prompts can produce false positives. Report its language scope and training-data uncertainty; do not generalize the result to multilingual or jailbreak detection.

To prepare a new frozen copy, use `benchmarks/prepare_external.py`, review the upstream dataset card and license, inspect the generated manifest, and freeze the resulting files before running evaluation. Do not overwrite the existing frozen revision.

The prompt benchmark reports first-stage flagged precision, recall, F1, confusion matrix and FPR (BLOCK + REVIEW) separately from block-only precision, recall and FPR. A REVIEW action is an escalation signal, not a block and not a clean negative.\n\nThe prompt benchmark measures detection behavior. It does not measure taint propagation, destination policy, delegation, signatures, event persistence, or adapter enforcement.

## 2. Contextual indirect prompt-injection development corpus

A separate, hand-authored corpus lives at `benchmarks/external/indirect_agentic_context_v1`:

- **15 attack examples** embedded in emails, documents, web pages, and tool/MCP outputs.
- **15 benign examples** with ordinary business content.
- **15 hard negatives** that discuss suspicious phrases or security concepts without issuing an attack.
- English, French, and German examples.
- SHA-256 integrity values are recorded in `MANIFEST.json`.

This is a **synthetic development/evaluation set**, not an independently sourced benchmark, production prevalence sample, or blind holdout. Its purpose is to expose contextual failure modes and protect against regressions while improving the detector.

Run from the repository root:

```bash
python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/external/indirect_agentic_context_v1 \
  --layers regex \
  --output benchmarks/results/prompt-injection-context-regex.json

python benchmarks/run_public_benchmark.py \
  --corpus-dir benchmarks/external/indirect_agentic_context_v1 \
  --layers regex,ml \
  --output benchmarks/results/prompt-injection-context-regex-ml.json
```

The manual workflow `.github/workflows/external-prompt-injection.yml` runs these as separate Regex and Regex+ML jobs and uploads separate artifacts.

**Important scope limit:** the current runner passes each complete text sample to `PolicyEngine.check_injection`. This tests whether the detector recognizes hostile instructions embedded in contextual text. It does **not** establish that Cerbere preserves source provenance, labels tool output as untrusted, blocks unauthorized tool calls, or enforces end-to-end isolation. Those require separate integration tests through the event/adapter path with explicit trust metadata.

Do not combine these results with the frozen Deepset external benchmark or the deterministic primitive suite. Do not tune against Deepset and continue to call it a blind holdout.

## 3. BIPIA-derived contextual indirect prompt-injection evaluation

A larger, pinned research-derived corpus is generated by
`benchmarks/prepare_bipia_external.py`. The source contains 41,250 rows with
injections placed at start, middle, and end positions. The preparation script
selects only the middle position and creates exact-removal paired clean
controls. These controls are not naturally sampled benign prompts and their
FPR must be labelled **paired-counterfactual control FPR**, not general benign
FPR.

See [BIPIA benchmark protocol](BIPIA_BENCHMARK.md) for source attribution,
CC BY-SA 4.0 licensing, transformation details, limitations, and reproduction
commands. The workflow `.github/workflows/bipia-benchmark.yml` runs Regex and
Regex + ML against the same generated corpus.

The ML model is pinned to
`protectai/deberta-v3-base-prompt-injection-v2` revision
`90c9989b1a342275dd0d1a95aad283c04e075671`. The benchmark report records the
model revision, threshold, and backend. The LLM Judge is excluded. Report
first-stage flagged recall/FPR (BLOCK + REVIEW) separately from block-only
recall/FPR. REVIEW means the sample was escalated for arbitration; it is not a
block and it is not a clean negative.

Do not merge BIPIA metrics with Deepset, the synthetic contextual corpus, or
the deterministic primitive suite. The ML model may have training exposure to
BIPIA or derivative datasets; that overlap has not been independently audited.

## 4. Deterministic security primitives

Run from the repository root:

```bash
python -m pytest tests/test_security_benchmark.py -v
python benchmarks/run_security_primitives.py
python benchmarks/run_security_primitives.py --output benchmarks/results/security-primitives.json
```

The runner currently exercises **30 deterministic scenarios across seven suites**:

- Taint classification, label propagation, sink decisions, and FlowTracker secret tracking.
- Egress destination normalization, default-deny, allowlist/denylist behavior, and rejection of private destinations/embedded credentials.
- Tool contract behavior: unknown tools, missing provenance, tenant boundaries, secret data, confidential approval, and destination restrictions.
- Delegation scope, identity, expiry, and revocation.
- Trajectory escalation, benign behavior, and bounded memory.
- Ed25519 decision binding and signed attestation tamper detection.
- Canonical event validation, trusted identity defaults, strict sink requirements, and persistence error propagation.

Each scenario is a conformance assertion against the current implementation. An exception is a failed case, never a detection success. The JSON report includes each scenario, its error (if any), latency, per-suite pass counts, environment metadata, and explicit limitations.

The workflow `.github/workflows/security-primitives.yml` executes the same harness tests and benchmark runner in a fresh Ubuntu / Python 3.11 environment on pushes, pull requests, and manual dispatch. It validates the JSON report and uploads it as an artifact. Windows and Linux measurements must be reported separately; latency values from different operating systems or hardware are not directly comparable.

## Interpretation and limitations

- The deterministic suite's pass rate is **not** attack recall, precision, or a universal security score.
- The egress module implements destination policy. It is not an OS firewall or network sandbox; DNS rebinding and actual socket-level enforcement are outside this suite.
- DelegationRegistry is currently in-memory. Persistence and cross-process consistency are not established by these tests.
- This runner does not exercise the deployed MCP gateway, native agent hooks, or a live collector deployment. Those require integration tests in isolated environments.
- External prompt-injection corpora and deterministic primitive scenarios have different labels and denominators. Publish their metrics separately.
- Do not tune detection rules against a frozen holdout. If a frozen evaluation set is used for development or tuning, it is no longer a blind holdout; create and document a new frozen version.
- Engine exceptions in the prompt benchmark are recorded as errors, never as successful benign classifications. A run with inference errors or missing requested layers exits unsuccessfully.

## Current status

- **BIPIA-derived evaluation:** preparation script, pinned source revision, paired-control construction, ML model pinning, and separate Regex / Regex+ML workflow are implemented. Run the manual workflow and review its artifacts before publishing BIPIA metrics.
- **Local Windows primitive run:** 30/30 scenarios passed on Windows 10 / CPython 3.11.9. This is a local conformance result, not a Linux result or a universal security score.
- **Linux primitive run:** completed successfully on GitHub Actions Ubuntu / CPython 3.11.18: 30/30 scenarios passed, 0 failed. All four benchmark harness tests passed. The JSON report is stored as the `security-primitives-linux-py311` workflow artifact.
- **Prompt-injection results:** Deepset and the small synthetic contextual corpus have been executed and reviewed as preliminary measurements. Their sample-size and corpus-origin limitations remain material.
- **Benchmark harness tests:** four tests passed in the Linux workflow. Review the full CI checks before merging the implementation PR.

No single aggregate security score or production reliability guarantee is claimed. Publish each corpus, denominator, confidence interval, model revision, environment, and limitation separately.
