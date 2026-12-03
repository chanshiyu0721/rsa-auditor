# rsa-auditor

[![CBOM & PQC Audit](https://github.com/chanshiyu0721/rsa-auditor/actions/workflows/cbom-audit.yml/badge.svg?branch=main)](https://github.com/chanshiyu0721/rsa-auditor/actions/workflows/cbom-audit.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)

[English](README.md) | [简体中文](README.zh-CN.md)

rsa-auditor inventories cryptography and helps teams plan a post-quantum cryptography (PQC) migration. It scans source code, gateway configuration, dependency manifests, and local X.509 certificates. It leaves scanned files untouched and produces a validated **CycloneDX 1.6 CBOM**, prioritized findings, snapshot diffs, and migration checks for reviewers.

## How it works

```mermaid
flowchart TD
    A["Local source code, configuration, and certificates"] --> B["Deterministic scans and offline CycloneDX 1.6 validation"]
    B --> C["Local redaction"]
    C --> D["Local audit rules"]
    C -.-> E["Optional OpenAI and DeepSeek review (--llm)"]
    D --> F["CBOM, findings, reports, and optional SARIF"]
    E --> F
    F --> G["Snapshot diff, waiver policy, and CI gates"]
```

## 30-second quickstart

From the checkout, install the base package once with Python 3.11 or later. The included fixture scan runs offline with no optional extras, API key, or external repository.

```sh
python -m pip install -e .
```

**Linux**

```sh
out="$(mktemp -d)"
rsa-auditor scan ./tests/fixtures --output-dir "$out" --no-llm
rsa-auditor validate-cbom "$out/cbom.json"
```

**Windows PowerShell**

```powershell
$out = Join-Path ([System.IO.Path]::GetTempPath()) ('rsa-auditor-fixtures-' + [Guid]::NewGuid().ToString('N'))
rsa-auditor scan .\tests\fixtures --output-dir $out --no-llm
rsa-auditor validate-cbom (Join-Path $out 'cbom.json')
```

The bundled fixtures produce the following output.

```text
Mode           Files scanned  CBOM assets  Findings
Deterministic  12             9            22
CycloneDX 1.6 CBOM is valid.
```

## What it scans

- **Source and configuration.** Python uses the standard-library AST. Go, Java, C, and C++ use Tree-sitter when installed and fall back to local rules. Supported inputs include Nginx, Envoy and Kubernetes YAML, Dockerfiles, dependency declarations (`go.mod`, `pyproject.toml`, `requirements*.txt`, `setup.cfg`, static literals in `setup.py`, and `pom.xml`), and X.509 files (`.pem`, `.crt`, `.cer`, and `.der`). The scanner records where `.key` files exist without reading their contents. Semgrep can run with the bundled local rules.
- **JavaScript and TypeScript.** Scan Node crypto calls, RSA and ECDSA JWT algorithms, and Web3 signing with secp256k1. The scanner uses Tree-sitter when installed and a local lexer otherwise. Dependency constraints come from `dependencies` and `devDependencies` in `package.json`.
- **Go key purpose.** Recognized X.509 and TLS identity calls can support a signature classification for RSA and ECDSA key generation within the same file or package. Conflicting usage or a lack of evidence keeps the existing key-generation hint.
- **CycloneDX 1.6.** `cbom.json` uses `cryptographic-asset` components and validates offline against the bundled BOM, SPDX, and JSF 0.82 schemas. Classical public-key algorithms carry `nistQuantumSecurityLevel: 0`.
- **Classical risks and PQC.** Findings separate key exchange and harvest-now-decrypt-later (HNDL) risks from signature size and compatibility checks. Go or Nginx TLS curve pinning yields `RemovePinning`. Wallet or external-protocol use of `secp256k1` yields `ProtocolLockedManualReview`. The scanner also detects standardized PQC and hybrid usage, including Python `ML-KEM` with `X25519`, Go `crypto/mlkem`, Java JCA `ML-KEM`/`ML-DSA`/`SLH-DSA`, and OpenSSL 3.5 EVP calls. The report groups findings into classical assets to review, PQC/hybrid assets, and ignored test findings.
- **Offline by default.** Optional `--llm` review sends locally redacted evidence to OpenAI Responses, DeepSeek, or another OpenAI-compatible Chat Completions endpoint. Redaction screens PEM private-key blocks, tokens, 64-digit hex keys, and connection credentials. Audits can fall back to local rules.
- **Progress and CI.** Compare two snapshots with `rsa-auditor diff` and gate selected changes with `--fail-on` or `--fail-on-regression`.

## Reproducible inventory benchmark (v0.5)

With the project installed, run `python benchmarks/run_benchmark.py` from the checkout. The bundled corpus covers 29 files and 177 lines, with 42 labeled inventory occurrences and 17 negative cases. It includes code, TLS configurations, a generated X.509 certificate, and a custom SDK rule. The offline run sent zero model requests and validated 28 CBOM components. [Corpus, labels, and scoring](benchmarks/README.md)

| Inventory precision | Inventory recall | F1 | Negative-case FPR | Role accuracy | Action accuracy |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 97.56% (40/41) | 95.24% (40/42) | 96.39% | 0.00% (0/17) | 92.86% (39/42) | 88.89% (8/9) |

On Windows x64 with Python 3.12 and the optional parsers installed, this run took **148.58 ms to scan** and **4.82 ms to audit**, averaging **5.29 ms per file**. Normalizing that observed runtime gives **8.67 seconds per 10,000 corpus lines**. The diagnostic output includes two missed labels and one extra generic ECDH finding. `ProtocolLockedManualReview` scored 3/4 and `RemovePinning` scored 4/4.

Add `--with-llm` to run a model-assisted comparison on the same synthetic inputs using a configured provider. The Markdown report compares scores, time, and request attempts. Add `--json` to save the metrics and per-finding changes as JSON.

## Recorded open-source benchmarks (v0.3)

These results came from `rsa-auditor scan <repo> --output-dir <out> --no-llm` runs in isolated directories. Repository status and file SHA-256 digests were unchanged after scanning, and every `cbom.json` passed `rsa-auditor validate-cbom`.

| Repository (stack) | Commit | Files scanned | Parser coverage | CBOM components | Findings (P0/P1/P2/P3) | Asset overview (classical / PQC or hybrid / ignored tests) | What the run found |
| --- | --- | ---: | --- | ---: | ---: | --- | --- |
| [paramiko/paramiko](https://github.com/paramiko/paramiko) (Python SSH2) | `0e9ccb9` | 103 | Python AST 70 / X.509 21 / YAML 10 / dependency manifests 2 | 36 | 63 (0 / 14 / 24 / 25) | 29 / **9** / 25 | `kex_mlkem.py` yielded 5 `ML-KEM-768` and 4 `X25519MLKEM768` findings. `kex_ecdh_nist.py` and `kex_curve25519.py` were classified as `key_exchange`. The run recorded the presence of 21 test `.key` files. |
| [caddyserver/certmagic](https://github.com/caddyserver/certmagic) (Go TLS/ACME) | `cfd2020` | 47 | Tree-sitter Go 44 / YAML 2 / `go.mod` 1 | 8 | 12 (0 / 6 / 0 / 6) | 6 / 0 / 6 | The run read `go 1.26.0` from `go.mod` and found production `RSA-2048/4096/8192` and `ECDSA-P256/P384` in `crypto.go` and `account.go`. Weak `RSA-128` and `CipherSuites` in test files were classified `P3 · IgnoreTestOrMock`. |
| [ethereum/eth-keys](https://github.com/ethereum/eth-keys) (Web3 signing) | `f636299` | 39 | Python AST 33 / YAML 5 / dependency manifests 1 | 1 | 6 (0 / 0 / 4 / 2) | 4 / 0 / 2 | The run read `coincurve>=21.0.0` from `pyproject.toml`. All 4 production `ECDSA-secp256k1` findings were routed to **`ProtocolLockedManualReview`** for protocol review before considering ML-DSA. Test factories were classified P3. |

The recorded Paramiko v0.3 online DeepSeek audit finished in `LLM-Audited` mode with 0 fallbacks and 0 warnings, adding protocol-boundary classifications for 9 findings. The recorded v0.2 → v0.3 `diff` resolved 4 classical false positives in `kex_mlkem.py` and added 9 PQC/hybrid locations.

<details>
<summary>Reproduce the three offline scans in PowerShell</summary>

Install the `[parsers]` extra and make `rsa-auditor` available in the current shell.

```powershell
$benchDir = Join-Path $env:TEMP ('rsa-auditor-bench-' + [Guid]::NewGuid().ToString('N'))
$repos = [ordered]@{
    paramiko = @('https://github.com/paramiko/paramiko.git', '0e9ccb91e0f9a68f2587233d523ad7fe46e730fe')
    certmagic = @('https://github.com/caddyserver/certmagic.git', 'cfd20205029dd9bd1166cdbd3e9708cba4d4db26')
    'eth-keys' = @('https://github.com/ethereum/eth-keys.git', 'f6362996bf51aa65a081295df411a6e315940daf')
}

foreach ($repo in $repos.Keys) {
    $url, $commit = $repos[$repo]
    $repoDir = Join-Path $benchDir $repo
    $outDir = Join-Path $benchDir "report-$repo"
    git init --quiet $repoDir
    if ($LASTEXITCODE -ne 0) { throw "Could not initialize a temporary repository for $repo" }
    git -C $repoDir fetch --depth 1 $url $commit
    if ($LASTEXITCODE -ne 0) { throw "Could not fetch the pinned commit for $repo" }
    git -C $repoDir checkout --quiet --detach FETCH_HEAD
    if ($LASTEXITCODE -ne 0) { throw "Could not check out the pinned commit for $repo" }
    rsa-auditor scan $repoDir --output-dir $outDir --no-llm
    if ($LASTEXITCODE -ne 0) { throw "Scan failed for $repo" }
    rsa-auditor validate-cbom (Join-Path $outDir 'cbom.json')
    if ($LASTEXITCODE -ne 0) { throw "CBOM validation failed for $repo" }
}
```

</details>

## Install and scan a repository

Use Python 3.11 or later on Windows or Linux. To enable the optional Tree-sitter parsers, install `.[parsers]`. If those parsers are missing, the report shows the local fallback mode.

```sh
python -m pip install -e .
python -m pip install -e ".[parsers]"
rsa-auditor scan ./local-repo --output-dir ./audit-output --no-llm --sarif
rsa-auditor validate-cbom ./audit-output/cbom.json
rsa-auditor report ./audit-output/audited_findings.json --output ./audit-output/review.md
```

Put the output directory outside the repository being scanned. The default remains offline if you omit `--no-llm`. Repeat `--exclude` to exclude paths using globs relative to the scan target. `--fail-on P0` or `--fail-on P1` writes the reports before returning `2` on a finding at the threshold. The P1 threshold includes P0. Add `--strict-coverage` to fail after report generation when any supported file was unreadable, linked, larger than 4 MiB, incorrectly encoded, or could not be fully parsed. The coverage summary lists discovered, scanned, and skipped files with reason categories. Unreadable directories also trigger the gate and are listed separately. A missing optional grammar uses the local fallback. If a grammar rejects a file, any findings recovered by the fallback are retained and the file counts as skipped.

| Output | Contents |
| --- | --- |
| `cbom.json` | CycloneDX 1.6 inventory validated offline against the bundled official schemas |
| `audited_findings.json` | Structured findings, source locations, risk rationale, migration recommendations, and verified references |
| `audit_report.md` | Review summary, prioritized findings, scan coverage, and follow-up checks |
| `results.sarif` | SARIF 2.1.0 results when requested with `--sarif` |

Certificate and configuration findings come from static evidence. Have the deployment owner confirm deployed versions, certificate chain trust, and TLS negotiation. Review TLS key establishment and application signatures separately. Migration recommendations are for human review.

### SARIF export

`--sarif` writes repository-relative locations, line ranges, and stable partial fingerprints to `results.sarif`. P0 and P1 are errors, P2 is a warning, and P3 is a note. Add `--sarif-include-suppressed` to include ignored tests, mocks, and false positives as suppressed notes. Active waivers appear as external suppressions with a generic justification.

### Compare two scans

```sh
rsa-auditor diff ./baseline/cbom.json ./current/cbom.json --output ./cbom-diff.md --json-output ./cbom-diff.json
rsa-auditor diff ./baseline/audited_findings.json ./current/audited_findings.json --output ./audit-diff.md --fail-on-regression
```

Use two snapshots of the same type. The CBOM diff validates against CycloneDX 1.6 offline. Both diff modes prefer the stable fingerprint and fall back to location-based matching for older records without one. A finding whose line moved is counted under `relocated` and continues as the same finding. The audit diff shows changes to priorities and recommended actions, plus counts before and after at each priority. Without `--output`, the Markdown goes to the terminal. `--json-output` saves a structured copy. Use separate paths for the inputs and outputs.

With `--fail-on-regression`, the audit gate flags newly added P0 or P1 production classical risks, excluding tests and false positives. The CBOM gate flags new classical public-key assets or locations with NIST quantum security level 0. Both gates finish writing the reports before returning `2`.

### Time-limited waivers

Pass a reviewed YAML file to `scan --waivers` or `diff --waivers`. Each entry selects exactly one of `fingerprint`, `finding_id`, or the pair `file_path` and `algorithm`. Copy the stable 16-character `fingerprint` from a finding's `evidence` in `audited_findings.json` to keep the waiver valid when its line moves. Paths are POSIX relative to the scan root.

```yaml
waivers:
  - fingerprint: '0123456789abcdef'
    reason: The TLS upgrade is scheduled for the next maintenance window.
    owner: Platform Security
    expires: 2027-06-30
```

```sh
rsa-auditor scan ./local-repo --output-dir ./audit-output --no-llm --sarif \
  --waivers ./.rsa-auditor-waivers.yaml --fail-on P1
rsa-auditor diff ./baseline/audited_findings.json ./audit-output/audited_findings.json \
  --waivers ./.rsa-auditor-waivers.yaml --fail-on-regression
```

A waiver stays active through its expiration date in UTC. The asset stays in the CBOM and the finding retains its priority in the report, which records the owner, reason and expiry. Active waivers skip the risk gate. Expired waivers trigger a warning and the usual gate rules apply. The diff gate uses the explicitly supplied policy. The `finding_id` selector works with audit snapshots and CBOMs from V0.4.0 onward. Use the path and algorithm pair for older CBOMs.

### Scan internal SDKs with custom rules

Add reviewed patterns in a local `rules.yaml` file. Rules match locally redacted code after comment masking. They use the same report, CBOM, waiver, and diff pipeline as built-in findings. A native finding at the same path, line, and algorithm takes precedence. The policy file is excluded from scan coverage if it is inside the target.

```yaml
rules:
  - id: corp-rsa-sign
    languages: [python, go, javascript, typescript, java]
    pattern: '\bcorp_crypto\.sign_rsa\s*\('
    algorithm: RSA-2048
    asset_type: algorithm
    usage_hint: signature
    library: corp_crypto
    confidence: high
```

```sh
rsa-auditor scan ./local-repo --output-dir ./audit-output --rules-file ./rules.yaml --strict-coverage
```

Rule files are limited to 64 KiB, 64 entries, and eight YAML nesting levels. Patterns have bounded matching time. Quoted text remains available for matching options such as algorithm names, so include call context when writing patterns. A match limit or timeout marks the affected file as incomplete, so `--strict-coverage` catches it.

## CI checks

The [GitHub Actions workflow](.github/workflows/cbom-audit.yml) defines these jobs.

- `test` runs the full suite on Windows and Ubuntu with Python 3.11 and 3.12.
- `package` builds and checks the wheel and source distribution. It exercises offline scan, SARIF export, schema validation, report, diff, and the benchmark from an installed wheel.
- `cbom-audit` scans the repository offline, validates the CBOM, and gates P0 findings. When `.github/cbom-baseline/audited_findings.json` exists, the job also checks for regressions. The job saves the reports and SARIF as workflow artifacts.
- `sarif-upload` runs when you manually dispatch the workflow with `upload_sarif` enabled. This job alone receives `security-events: write` and uploads `results.sarif` to GitHub Code Scanning. [GitHub SARIF upload documentation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

| Exit code | Meaning |
| --- | --- |
| `0` | The scan, validation, or comparison completed without triggering a gate. |
| `1` | An invalid path, conflicting arguments, schema errors, or an output error prevented completion. |
| `2` | The reports were written and `--fail-on` or `--fail-on-regression` found a match. |
| `3` | The reports were written and `--strict-coverage` found a skipped supported file or unreadable directory. If the risk gate also fires, exit `2` takes precedence and the coverage warning is still printed. |

## Optional model review

Install `python -m pip install -e ".[llm]"` and explicitly pass `--llm` to `scan`. Models receive evidence after local redaction. If connectivity or a request fails, the report records the fallback to local rules. The output directory holds separate interface caches under `.rsa_auditor_cache/`.

Chat Completions returns a finding ID and four classification fields. Local rules produce risk grades, explanations, and references. Empty output, invalid JSON, invalid fields, and mismatched finding IDs can trigger up to two retries per request. Batches or findings without a valid result fall back to local rules. Reports use `LLM-Partial` if some model results are valid and cache those results, or `LLM-Audited` when all model audits complete. The last retry disables thinking at the official DeepSeek endpoint. [DeepSeek JSON mode](https://api-docs.deepseek.com/guides/json_mode/)

`RSA_AUDITOR_API_MODE` defaults to `auto`. It selects Responses if `OPENAI_BASE_URL` is unset or its host is `api.openai.com`, and Chat Completions for other endpoints. Set it to `responses` or `chat_completions` to choose explicitly.

### DeepSeek setup in Windows PowerShell

Run these commands from the checkout. The prompt masks input on screen. Environment variables are available to the current terminal and its child processes.

```powershell
$deepseekKey = Read-Host 'Enter DeepSeek API key' -AsSecureString
$env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new('', $deepseekKey).Password
$env:OPENAI_BASE_URL = 'https://api.deepseek.com'
$env:RSA_AUDITOR_API_MODE = 'chat_completions'
$env:RSA_AUDITOR_FAST_MODEL = 'deepseek-flash'
$env:RSA_AUDITOR_DEEP_MODEL = 'deepseek-v4-pro'
```

`OPENAI_API_KEY` takes precedence. You can use `DEEPSEEK_API_KEY` for the official DeepSeek HTTPS endpoint or set `RSA_AUDITOR_PROVIDER=deepseek` to select that endpoint. If model variables are unset, the official DeepSeek endpoint uses the two models above. Other endpoints default to `gpt-5-mini` and `gpt-5`. To override the network timeout, set `RSA_AUDITOR_API_TIMEOUT` in seconds.

## Development checks

```sh
python -m pip install -e ".[test,parsers,llm]"
pytest -v
```

Tests copy the fixtures to a temporary location and generate test certificates at runtime. Coverage includes redaction, the offline network boundary, file hashes before and after scans, schema validation, and mocked model responses.

## License

The project uses the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and the [schema source record](src/rsa_auditor/resources/schemas/SOURCES.txt) for the CycloneDX schema sources and attribution. The project's scan boundaries and vulnerability reporting process are documented in [SECURITY.md](SECURITY.md).
