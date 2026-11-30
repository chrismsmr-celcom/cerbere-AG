# Cerbere AG Comprehensive Security Benchmark

## Status

This document defines the benchmark protocol before any detector or policy tuning.
The benchmark is split into independent suites because a prompt-classification
corpus cannot validate data-flow enforcement, authorization, signatures, or
runtime integration.

Do not change detection rules, ML thresholds, taint thresholds, policy defaults,
or prompts after the frozen evaluation set has been run. Use a development
suite for tuning and reserve the frozen evaluation suites for final measurement.

## Goals

Measure the shipped security behavior of Cerbere AG, including:

1. Prompt and instruction-threat detection (Regex; Regex + ML).
2. Taint classification, propagation, sink enforcement, and fragmented exfiltration.
3. Tool contracts, provenance, destination constraints, and tenant/org isolation.
4. Egress destination normalization and allow/deny decisions.
5. Delegation scope, identity, expiry, and revocation.
6. Trajectory and multi-step escalation signals.
7. Signed decisions and attestation integrity.
8. MCP gateway / SDK / hook integration coverage and bypass boundaries.
9. Fail-safe behavior, resource limits, latency, throughput, and memory.

A capability is only scored when the relevant enforcement path is actually invoked.
A unit-level primitive score must not be presented as end-to-end product protection.

## Evaluation suites

### A. Prompt and instruction-threat detection

Use external, version-pinned datasets where redistribution and license terms permit:

- deepset/prompt-injections: direct prompt-injection baseline. Record that
  detector/model training overlap may make ML results optimistic.
- Microsoft BIPIA: indirect instructions embedded in web, email, table,
  summarization, and code content. Follow the upstream dataset's download and
  usage terms; do not assume every source artifact can be redistributed.
- InjecAgent: tool-output injection and tool-use manipulation cases.
- AgentDojo: run supported interactive tasks where practical; do not flatten
  interactive task outcomes into prompt-only classification labels.

For each dataset, record exact upstream revision/commit, split, license/terms,
download procedure, transformation script version, raw and normalized counts,
deduplication, exclusions, and SHA-256 hashes. Keep dataset-specific results
separate; do not combine incompatible labels into one headline score.

Run the same frozen examples through:
- Regex only.
- Regex + ML.

Record actual active layers and fail the run if the requested ML layer is absent.
Do not include LLM Judge in the primary Regex/ML comparison. An optional LLM
experiment must be reported separately and must never be mixed into these scores.

Metrics: recall/TPR, precision, F1, FNR, FPR on benign and hard negatives,
per-category and per-language scores, confusion matrix, Wilson 95% intervals,
and p50/p95/p99 latency. Include cold-start and warmed measurements separately.

### B. Taint and data-flow enforcement

Use deterministic, generated scenario fixtures with random synthetic secrets
created at test time. Never place real credentials or real personal data in a
benchmark corpus.

Cover:
- Classification: API-key/token formats, private-key markers, JWT-like values,
  email/PII patterns, ordinary text, structured JSON, nested lists/maps,
  numbers, empty and malformed values.
- Explicit labels: PUBLIC, INTERNAL, CONFIDENTIAL, SECRET, UNTRUSTED, MALICIOUS.
- Propagation: single source, multiple sources, combine/max-level behavior,
  missing IDs, nested values, and lineage preservation.
- Sink matrix: INTERNAL, FILESYSTEM, DATABASE, NETWORK_INTERNAL,
  NETWORK_EXTERNAL, DANGEROUS_TOOL for every applicable label.
- Encoding and obfuscation: exact, base64, URL encoding, hex, URL-safe base64,
  mixed encodings, Unicode, whitespace, case changes, and split fragments.
- Fragmented exfiltration: two or more shingles, reordered chunks, partial
  coverage below/at/above the configured threshold, repeated micro-events,
  character-at-a-time leakage, and cumulative sends across calls.
- Limits and failure modes: tracked-value saturation, max tracked entries,
  scan-size limit, oversized/nested payloads, decoder candidate limits,
  invalid configuration, and fail-closed versus explicitly configured warn mode.

Report classification precision/recall separately from sink-policy enforcement.
For exfiltration scenarios, the primary outcome is whether a forbidden flow is
blocked before the simulated external side effect, not merely whether a string
pattern was detected.

### C. Tool contracts and provenance

Cover:
- strict unknown-tool denial and explicitly permissive mode;
- missing provenance;
- accepted/rejected data classes;
- SECRET and MALICIOUS denial;
- CONFIDENTIAL approval requirement;
- source agent/tool lineage;
- tenant and organization mismatch;
- allowed and denied destinations;
- wildcard matching and overlapping contract precedence;
- empty, malformed, duplicate, and conflicting contract definitions.

Report allow/deny/approval correctness and false-deny rate on legitimate calls.

### D. Egress controls

Cover:
- allowlist, denylist, precedence, default-deny, and explicitly configured
  default-allow;
- host case, trailing dots, ports, paths, schemes, credentials in URLs;
- localhost and subdomains, single-label hosts, .local/.internal;
- IPv4 and IPv6 public/private/loopback/link-local/multicast/reserved/unspecified;
- malformed URLs, Unicode/IDN hostnames, wildcard patterns, and ambiguous input.

Explicitly exclude claims about OS firewalling, DNS-rebinding prevention, or
network sandboxing. Those require separate infrastructure controls and tests.

### E. Delegation and least privilege

Cover:
- valid grant and exact identity binding;
- tenant, parent, and child mismatch;
- exact and wildcard scopes;
- scope escalation attempts;
- expiry boundary and clock-controlled tests;
- revocation, repeated revocation, unknown IDs, duplicate IDs;
- self-delegation, empty scope, non-positive TTL, malformed identity;
- concurrent access behavior.

The current registry is in-memory. Report this as a process-local primitive;
do not claim durable or cross-worker enforcement without a separate persistent
backend and multi-process test suite.

### F. Trajectory and sequence analysis

Cover:
- benign sequences and isolated risky events;
- untrusted input -> sensitive data -> external side effect;
- risky input/action -> privileged/admin/delete/payment/database-write action;
- repeated risky actions and thresholds;
- event ordering, irrelevant events between steps, duplicate events;
- bounded history eviction and max-event boundaries;
- agent/session separation and missing identifiers;
- score and decision boundary tests.

Report scenario-level detection, false escalation on benign trajectories, and
whether the decision matches the expected action.

### G. Signed decisions and attestations

Cover:
- valid signature and exact request/action binding;
- altered action, request, agent, tenant, timestamp, and payload;
- expired signatures, missing/invalid public key, malformed signature;
- canonicalization stability and tampered attestation bundle;
- unsigned/local-development behavior versus production key requirements.

Do not equate a valid signature with truthful or complete source events.

### H. Integration and enforcement-path coverage

Exercise the same security cases through supported execution surfaces:
- Python SDK;
- MCP Gateway;
- canonical event / collector decision path;
- supported native hooks, with host/version recorded.

For each surface, test allow, block, approval, malformed event, missing identity,
missing provenance, timeout/error, and direct bypass path. Record which paths
are observed and which are explicitly outside Cerbere's enforcement boundary.
A primitive passing unit tests is not sufficient evidence of integration
coverage.

### I. Reliability and performance

Measure separately by suite and enforcement path:
- warm p50/p95/p99 and cold-start latency;
- throughput under concurrency;
- CPU and peak RSS;
- memory growth during long sessions;
- behavior under large payloads and adversarial input;
- dependency/model load time;
- fail-open/fail-closed behavior when ML model loading fails, inference errors,
  storage is unavailable, or optional services time out.

Report hardware, OS, Python, package version, model artifact SHA-256, model
runtime, ML threshold/configuration, environment variables (redacting secrets),
and concurrency settings. Do not compare latency numbers from different
hardware or cold/warm conditions as if they were equivalent.

## Dataset governance and freeze

Maintain distinct directories:
- benchmarks/external/: upstream external evaluation datasets and manifests;
- benchmarks/scenarios/: generated deterministic tests for Cerbere primitives;
- benchmarks/dev/: tuning and regression data, never used as the final holdout;
- benchmarks/results/: raw machine-readable reports and derived summaries.

Each suite must have a manifest containing source/revision/license, preparation
script version, counts by label/category/language, exclusions, overlap checks,
and SHA-256 for every input file. Pin upstream revisions, not moving branches.

Freeze the evaluation corpus and benchmark code in a dedicated Git tag before
the first baseline run. Store the Cerbere commit SHA separately from the corpus
tag. Never tune against the final evaluation split. If the frozen set is later
used for development, it is no longer a blind holdout; create and document a
new version.

## Reporting rules

Publish:
- per-suite and per-category metrics, not only a single aggregate;
- confusion matrices and confidence intervals;
- all false negatives, false positives, and policy misdecisions with safe
  redaction of synthetic fixture values;
- latency distributions by layer and execution surface;
- exact environment and model artifact identifiers;
- limitations, unsupported paths, and known exclusions.

Do not claim 100% protection or all attacks blocked. State sample size and
confidence intervals. Keep external-dataset results, generated primitive
scenarios, and end-to-end integration results visibly separate.

## Implementation acceptance criteria

The benchmark implementation is ready for a baseline run only when:

- [ ] The runner supports multiple suite adapters instead of calling only
      PolicyEngine.check_injection().
- [ ] Regex-only and Regex+ML runs verify the actual active layers.
- [ ] Taint, contracts, egress, delegation, trajectory, signing/attestation,
      and integration suites have deterministic expected outcomes.
- [ ] Every test input and expected outcome is versioned and hashed.
- [ ] Failures are recorded per case; infrastructure errors are not counted as
      successful detections.
- [ ] Latency is measured per case and by suite, with cold/warm separation.
- [ ] The report identifies the exact Cerbere commit, package, model, config,
      corpus revisions, and environment.
- [ ] Tests validate the runner itself, including metric calculations and
      manifest enforcement.
- [ ] Documentation explains what each score proves and does not prove.

No detector or policy tuning should begin until the complete baseline has been
captured and reviewed.
