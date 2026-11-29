# Security evaluation

Evaluation runs offline against a newly migrated SQLite database. The harness
registers the synthetic assets, then runs the production profile matchers and
scan pipeline. It writes no files into a hosted environment. The Evaluation page
loads the measured JSON bundled with the application.

## Corpus and methodology

The bundled run covers 79 independently labeled cases, including 70 protected
content or canary cases and nine benign controls. Fixture generation draws from
the fixed and source corpus manifests, the base64 and canary manifests, and
the existing Winnowing excerpt regression. The report records case SHA-256
digests, manifest digests, scenario labels, parameters and observed reasons.
Case labels follow fixture provenance. For example, any known copied fragment
counts as positive even if it is shorter than a configured policy threshold.

Raw profile comparisons use fixed, FastCDC and Winnowing thresholds of 1,024,
2,048 and 2,048 bytes respectively. Winnowing also requires four distinct
fingerprints. These comparisons evaluate raw bytes only. The 39 encoded,
canary and unsupported format cases excluded from raw comparison are listed
explicitly. Policies v1 through v5 process all 79 cases with partial blocking
enabled. UTF-16 conversions and compressed ZIP archives are attempted as
unsupported transforms, so misses remain in policy denominators.

TP means a raw threshold match or a policy block on a positive case. TN means
no match or ALLOW on a benign case. FP and FN are the corresponding errors.
A defensive resource-limit block or an indeterminate verdict is recorded
separately and receives no true-positive credit. Precision is TP/(TP+FP),
recall is TP/(TP+FN), and F1 is 2TP/(2TP+FP+FN). Detection rate uses TP over
all applicable positives, including indeterminate positives. Zero denominators
produce an undefined value.

Three sequential observations per applicable case contribute to p50 and
nearest-rank p95. Raw timings include fingerprinting, lookup and the local SQL
transaction. Policy timings include upload-byte preparation, decoding, the
scan, and transaction commit. They exclude HTTP, upload transport, transfers,
release, and hosted infrastructure. Timings vary with machine and load.

## Reproduce

Install the backend development requirements in the project virtual environment.
From the repository root, pass an external work directory and write to a new results file.

```powershell
$rsPython = "$env:LOCALAPPDATA\RootSentinel\venvs\phase02\Scripts\python.exe"
$rsEvidence = Join-Path $env:LOCALAPPDATA 'RootSentinel\evaluation'
New-Item -ItemType Directory -Force $rsEvidence | Out-Null
& $rsPython -B scripts/evaluate_security.py --work-dir $rsEvidence --samples 3 --output "$rsEvidence\results.json"
```

The [bundled result](../frontend/src/features/evaluation/results.json) contains
the full case data and grouped metrics. Keep raw evidence outside Git.
Compare classification and case digests across runs. Compare latency only with
the operating system, interpreter, hardware and workload in view.

## Audit tamper demonstration

The existing audit verifier accepted an intact three-record reference chain.
After one authenticated event body changed without updating its MAC, the same
verifier rejected the chain at sequence 2. This check measures audit integrity
behavior independently of scan detection. The [audit protocol](audit-spec.md)
describes the role of independently retained checkpoints in rollback detection.

## Limits

The fixture set is small, related samples share source material, and the benign
set is deliberately limited. Controlled precision and recall cannot estimate
field accuracy or the operational false-positive rate. The application does
not inspect operating-system activity, arbitrary external traffic, archives,
encrypted files, screenshots, or document semantics. The deliberate encoded
fixture illustrates [T1027.013](https://attack.mitre.org/techniques/T1027/013/)
as a teaching scenario. A match alone supplies no evidence of attacker intent
or delivery to an external destination.
