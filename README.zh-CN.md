# rsa-auditor

[![CBOM & PQC Audit](https://github.com/chanshiyu0721/rsa-auditor/actions/workflows/cbom-audit.yml/badge.svg?branch=main)](https://github.com/chanshiyu0721/rsa-auditor/actions/workflows/cbom-audit.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)

[English](README.md) | [简体中文](README.zh-CN.md)

只读密码学清单（CBOM）自动化扫描与后量子密码（PQC）迁移评估工具。面向多语言代码库、网关配置、依赖清单与本地 X.509 证书执行**零修改静态审计**，输出通过官方 Schema 校验的 **CycloneDX 1.6 CBOM**、HNDL 风险分层结论、双快照对比报告及人工迁移核对清单。

## 工作流程

```mermaid
flowchart TD
    A["本地源码、配置和证书"] --> B["确定性扫描与 CycloneDX 1.6 离线校验"]
    B --> C["本地脱敏"]
    C --> D["本地规则引擎"]
    C -.-> E["可选 OpenAI 与 DeepSeek 审计（--llm）"]
    D --> F["CBOM、报告与可选 SARIF"]
    E --> F
    F --> G["快照对比、豁免策略与 CI 门禁"]
```

## 30 秒 Quickstart（无需额外依赖）

在项目根目录使用 Python 3.11 或更新版本安装基础包一次。自带样例可直接离线扫描，无需可选依赖、API Key 或外部仓库。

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

下例为自带样例的实测输出。

```text
Mode           Files scanned  CBOM assets  Findings
Deterministic  12             9            22
CycloneDX 1.6 CBOM is valid.
```

## 核心能力与定位

- **多模态确定性发现**：Python（标准库 `ast`）、Go / Java / C / C++（Tree-sitter 优先，缺失时自动回退至本地规则）、网关与容器配置（Nginx、Envoy/K8s YAML、Dockerfile）、依赖声明（`go.mod`、`pyproject.toml`、`requirements*.txt`、`setup.cfg`、`setup.py` 静态字面量、`pom.xml`），以及本地 X.509 证书链（`.pem`/`.crt`/`.cer`/`.der`）。私钥文件（`.key`）仅记录存在位置，绝不读取内容。可选集成随包规则的 `semgrep`。
- **JavaScript 与 TypeScript**。识别 Node.js 密码学原语、JWT 中的 RSA 与 ECDSA 算法，以及 Web3 的 secp256k1 签名。优先使用 Tree-sitter，可回退到本地词法分析。从 `package.json` 的 `dependencies` 和 `devDependencies` 提取版本声明。
- **Go 密钥用途**。同文件或同包内的 X.509 与 TLS 身份证据可用于判断 RSA、ECDSA 密钥是否用于签名。证据不足或存在冲突时保留通用密钥生成标记。
- **标准化 CBOM 与离线校验**：输出符合 CycloneDX 1.6 `cryptographic-asset` 规范的 `cbom.json`，随包分发官方 JSON Schema（`bom-1.6` / `spdx` / `jsf-0.82`）并完全离线校验，经典公钥算法统一标注 `nistQuantumSecurityLevel: 0`。
- **经典风险与正向 PQC 双识别**：
  - 区分 **密钥交换（防 HNDL）** 与 **数字签名（尺寸/兼容评估）**，识别 Go/Nginx 硬编码曲线锁定（`RemovePinning`），并将 `secp256k1` 钱包/外部协议强制路由至 `ProtocolLockedManualReview`。
  - 识别标准化 PQC 与混合组调用（如 Python `ML-KEM` + `X25519` 联合识别为 `X25519MLKEM768`、Go `crypto/mlkem`、Java JCA `ML-KEM`/`ML-DSA`/`SLH-DSA`、OpenSSL 3.5 EVP 接口），报告摘要给出“经典待评估 / 已采用 PQC 或混合 / 测试忽略”资产分布。
- **默认离线 + 脱敏后可选 LLM 审计**：默认及 `--no-llm` 完全离线执行本地规则。显式启用 `--llm` 时，先经过 `security/redactor.py` 强制清除 PEM 私钥块、API Token、64 位十六进制密钥与连接串凭据，再调用 OpenAI Responses API 或 DeepSeek / OpenAI-compatible Chat Completions 接口，失败时自动降级本地规则。
- **双快照进度对比与 CI 门禁**：提供 `rsa-auditor diff` 对比两次扫描的资产净变化与优先级迁移进度，支持 `--fail-on` 与 `--fail-on-regression` 阻断新增量子脆弱硬编码。

## 多语言真实开源仓实测（V0.3）

以下数据均在隔离临时目录执行 `rsa-auditor scan <repo> --output-dir <out> --no-llm` 实测得到，全仓 `git status` 与文件 SHA-256 摘要扫描前后零改动，且 `cbom.json` 全部通过 `rsa-auditor validate-cbom` 校验：

| 演练仓库（技术栈） | Commit | 扫描文件 | 解析覆盖 | CBOM 组件 | 审查发现（P0/P1/P2/P3） | 资产概览（经典 / PQC混合 / 测试忽略） | 关键实测验证点 |
| --- | --- | ---: | --- | ---: | ---: | --- | --- |
| [paramiko/paramiko](https://github.com/paramiko/paramiko)（Python SSH2） | `0e9ccb9` | 103 | Python AST 70 / X.509 21 / YAML 10 / 依赖 2 | 36 | 63（0 / 14 / 24 / 25） | 29 / **9** / 25 | `kex_mlkem.py` 精准识别为 5 条 `ML-KEM-768` + 4 条 `X25519MLKEM768`；`kex_ecdh_nist.py`/`kex_curve25519.py` 归类 `key_exchange`；21 个 `.key` 测试文件仅记存在性 |
| [caddyserver/certmagic](https://github.com/caddyserver/certmagic)（Go TLS/ACME） | `cfd2020` | 47 | Tree-sitter Go 44 / YAML 2 / `go.mod` 1 | 8 | 12（0 / 6 / 0 / 6） | 6 / 0 / 6 | 提取 `go.mod` (`go 1.26.0`)；检出 `crypto.go`/`account.go` 生产 `RSA-2048/4096/8192` 与 `ECDSA-P256/P384`，测试文件内弱 `RSA-128` 与 `CipherSuites` 自动归入 `P3 · IgnoreTestOrMock` |
| [ethereum/eth-keys](https://github.com/ethereum/eth-keys)（Web3 签名库） | `f636299` | 39 | Python AST 33 / YAML 5 / 依赖 1 | 1 | 6（0 / 0 / 4 / 2） | 4 / 0 / 2 | 提取 `pyproject.toml` (`coincurve>=21.0.0`)；4 条生产 `ECDSA-secp256k1` 命中全部精确路由至 **`ProtocolLockedManualReview`**（禁止误报自动切换 ML-DSA），测试工厂归入 `P3` |

此外，在 Paramiko V0.3 实测中同时验证了 **DeepSeek 在线审计（`LLM-Audited`）**：0 回退、0 警告，补充 9 条协议边界判读；以及 **`rsa-auditor diff`** 对 V0.2 → V0.3 快照的进度对比（消除 4 条 `kex_mlkem.py` 经典误报、新增 9 条 PQC/混合资产位置）。

<details>
<summary>复现三仓离线实测命令（PowerShell）</summary>

先按下文安装带 `[parsers]` 的版本，并确认当前终端能调用 `rsa-auditor`。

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
    if ($LASTEXITCODE -ne 0) { throw "无法创建 $repo 的临时仓库" }
    git -C $repoDir fetch --depth 1 $url $commit
    if ($LASTEXITCODE -ne 0) { throw "无法获取 $repo 的固定提交" }
    git -C $repoDir checkout --quiet --detach FETCH_HEAD
    if ($LASTEXITCODE -ne 0) { throw "无法检出 $repo 的固定提交" }
    rsa-auditor scan $repoDir --output-dir $outDir --no-llm
    if ($LASTEXITCODE -ne 0) { throw "$repo 扫描失败" }
    rsa-auditor validate-cbom (Join-Path $outDir 'cbom.json')
    if ($LASTEXITCODE -ne 0) { throw "$repo CBOM 校验失败" }
}
```

</details>

## 可复现的资产识别基准（v0.5）

安装项目后，在仓库根目录执行 `python benchmarks/run_benchmark.py`。内置语料涵盖 29 个文件、177 行、42 个资产正例和 17 个负例，包含多语言源码、TLS 配置、现场生成的 X.509 证书和自定义 SDK 规则。离线运行发出 0 次模型请求，28 个 CBOM 组件通过校验。[语料、标注与计分方法](benchmarks/README.md)

| 资产精确率 | 资产召回率 | F1 | 负例误报率 | 用途准确率 | 动作准确率 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 97.56%（40/41） | 95.24%（40/42） | 96.39% | 0.00%（0/17） | 92.86%（39/42） | 88.89%（8/9） |

在 Windows x64、Python 3.12 及已安装可选解析器的环境中，本次**扫描耗时 148.58 ms，审计耗时 4.82 ms**，平均 **5.29 ms/文件**。按本次实测吞吐折算，约 **8.67 秒/万行**。诊断列出 2 个漏检和 1 个额外的通用 ECDH 发现。`ProtocolLockedManualReview` 命中 3/4，`RemovePinning` 命中 4/4。

配置模型服务后，显式添加 `--with-llm` 可对同一组合成输入做在线消融对比。Markdown 输出对照评分、耗时和请求尝试次数。添加 `--json` 可取得结构化指标与逐项分类变化。

## 安装

需要 Python 3.11 或更新版本。Windows 和 Linux 都可以使用本地解析。可选语言包缺失时，Go、Java 和 C/C++ 回退到内置规则，并在报告中显示解析模式。

```sh
python -m pip install -e .
python -m pip install -e ".[parsers]"
```

## 运行

```sh
rsa-auditor scan ./local-repo --output-dir ./audit-output --no-llm --sarif
rsa-auditor validate-cbom ./audit-output/cbom.json
rsa-auditor report ./audit-output/audited_findings.json --output ./audit-output/review.md
```

输出目录必须位于扫描目标之外。省略 `--no-llm` 时依然离线，可重复使用 `--exclude` 指定相对于目标根目录的排除模式。`--fail-on P0` 或 `--fail-on P1` 在写出报告后按阈值返回退出码 `2`（P1 阈值包含 P0）。输入或校验失败返回 `1`。

启用 `--strict-coverage` 后，若发现任何受支持文件不可读、属于链接、超过 4 MiB、编码不受支持或无法完整解析，工具会先生成报告，再以退出码 `3` 报告覆盖不足。报告列出发现、成功扫描、跳过的数量和原因。无法列出内容的目录也会触发门禁，并单独列示。缺少可选语法解析器时使用本地回退；已安装的解析器拒绝文件时，保留回退识别出的发现，并将该文件计为跳过。

| 输出 | 内容 |
| --- | --- |
| `cbom.json` | 通过随包官方 Schema 离线验证的 CycloneDX 1.6 密码学资产清单 |
| `audited_findings.json` | 结构化审计结论、来源位置、风险依据、迁移建议和经核验的资料引用 |
| `audit_report.md` | 审查摘要、按优先级排列的发现、解析覆盖和后续人工核对项 |
| `results.sarif` | 启用 `--sarif` 时导出的 SARIF 2.1.0 结果 |

证书与配置是静态证据，部署版本、证书链信任和握手状态需要部署方确认。TLS 密钥建立与应用签名分别评估。报告中的建议用于人工审查，扫描目标保持只读。

### 导出 SARIF

`--sarif` 输出仓库相对路径、发现的起始和结束行，以及稳定指纹。P0 与 P1 对应 `error`，P2 对应 `warning`，P3 对应 `note`。使用 `--sarif-include-suppressed` 可以保留被忽略的测试、Mock 和误报，标为抑制的 `note`。有效豁免使用通用说明标记为外部抑制。

### 比较两次扫描

```sh
rsa-auditor diff ./baseline/cbom.json ./current/cbom.json --output ./cbom-diff.md --json-output ./cbom-diff.json
rsa-auditor diff ./baseline/audited_findings.json ./current/audited_findings.json --output ./audit-diff.md --fail-on-regression
```

两份输入须为同一种快照。CBOM 使用 CycloneDX 1.6 官方 Schema 离线校验。两种 diff 均优先按稳定指纹匹配，旧快照没有指纹时回退至原有的位置匹配。只有行号移动的发现继续存在，另列入 `relocated`。审计快照记录优先级或建议动作的变更，报告列出各优先级的前后数量。省略 `--output` 时，Markdown 写到终端。`--json-output` 可同时保存结构化对比。请为输出使用单独的路径。

默认比较成功时退出码为 `0`。启用 `--fail-on-regression` 后，新增 P0 或 P1 生产经典风险（排除测试与误报），或在 CBOM 中新增 NIST 量子安全等级为 0 的经典公钥资产或位置，会在写出报告后返回 `2`。输入类型不一致、校验或写入失败返回 `1`。

### 带到期时间的豁免

`scan` 和 `diff` 可通过 `--waivers` 读取已评审的 YAML。每条豁免选择一种匹配方式，即 `fingerprint`、`finding_id`，或 `file_path` 与 `algorithm` 的组合。从 `audited_findings.json` 对应发现的 `evidence` 复制 16 位 `fingerprint`，行号移动时仍可命中。`file_path` 使用相对于扫描根目录的 POSIX 路径。

```yaml
waivers:
  - fingerprint: '0123456789abcdef'
    reason: TLS 升级已安排在下一维护窗口。
    owner: Platform Security
    expires: 2027-06-30
```

```sh
rsa-auditor scan ./local-repo --output-dir ./audit-output --no-llm --sarif \
  --waivers ./.rsa-auditor-waivers.yaml --fail-on P1
rsa-auditor diff ./baseline/audited_findings.json ./audit-output/audited_findings.json \
  --waivers ./.rsa-auditor-waivers.yaml --fail-on-regression
```

豁免在 UTC 到期日当天仍有效。资产继续列入 CBOM，报告保留原有优先级，并记录负责人、原因和到期日。有效豁免跳过风险门禁。过期后提示重新评审，并按常规规则参与门禁。`diff` 使用显式传入的策略文件。V0.4.0 起生成的 CBOM 支持按 `finding_id` 豁免，更早的 CBOM 可按路径和算法匹配。

### 用自定义规则扫描内部 SDK

在本地 `rules.yaml` 定义已评审的模式。规则匹配已屏蔽注释、经本地脱敏的代码，命中项进入同一套报告、CBOM、豁免和 diff 流程。同一路径、行号和算法同时命中时，优先保留内置扫描结果。规则文件位于目标内时，会自动排除在扫描覆盖统计之外。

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

单份规则文件上限为 64 KiB、64 条规则和 8 层 YAML 嵌套。匹配使用时限。引号中的文本可用于匹配算法等参数，编写规则时请带上调用上下文。达到匹配数量上限或超时时，文件记为覆盖不完整，可由 `--strict-coverage` 阻断。

## CI/CD 门禁集成

[GitHub Actions 工作流](.github/workflows/cbom-audit.yml) 定义了以下作业。

- `test` 在 Windows 和 Ubuntu 分别使用 Python 3.11 和 3.12 运行完整测试。
- `package` 构建并检查 wheel 与源码包，从独立环境安装 wheel，验证离线扫描、SARIF 导出、Schema 校验、报告、diff，并运行公开基准。
- `cbom-audit` 离线扫描当前仓库，校验 CBOM，并在发现 P0 时阻断。若仓库包含 `.github/cbom-baseline/audited_findings.json`，还会启用基线回退检查。可以从 CI 产物下载报告和 SARIF。
- `sarif-upload` 在手动运行工作流并启用 `upload_sarif` 时执行。只有该作业取得 `security-events: write`，用于把 `results.sarif` 上传到 GitHub Code Scanning。[GitHub SARIF 上传说明](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

| 退出码 | 含义 |
| --- | --- |
| `0` | 扫描/校验/对比通过，未触发门禁阈值 |
| `1` | 输入路径无效、参数冲突或 Schema 校验失败 |
| `2` | 已正常写出完整报告，但命中 `--fail-on` 或 `--fail-on-regression` 阻断策略 |
| `3` | 已写出完整报告，且 `--strict-coverage` 发现有受支持文件被跳过，或有目录不可读。风险门禁同时命中时优先返回 `2`，终端仍会提示覆盖率不足 |

## 可选模型审计

安装 `python -m pip install -e ".[llm]"` 后，显式使用 `--llm` 才会调用模型。不带此选项时，只运行本地规则。在线审计只发送本地脱敏后的证据。连接或请求失败时，报告会注明回退到本地规则。缓存按接口分开，保存在输出目录下的 `.rsa_auditor_cache/`。

Chat Completions 只需返回发现 ID 与四项分类。风险等级、说明和引用由本地规则生成。空内容、JSON 语法错误、字段错误或发现 ID 不匹配时，每个请求最多重试两次。若仍无有效结果，只有受影响的批次或发现使用本地规则。取得了部分有效模型结果时，报告标为 `LLM-Partial` 并保存这些结果的缓存；所有模型审计完成时，报告标为 `LLM-Audited`。DeepSeek 官方端点的最后一次重试会关闭思考模式。[DeepSeek JSON 模式](https://api-docs.deepseek.com/guides/json_mode/)

`RSA_AUDITOR_API_MODE` 默认是 `auto`。未设置 `OPENAI_BASE_URL` 或其主机名为 `api.openai.com` 时使用 Responses API，其余地址使用 Chat Completions。可显式设置为 `responses` 或 `chat_completions`。

### DeepSeek（Windows PowerShell）

在项目目录执行。输入掩码仅隐藏终端上的键入内容，环境变量供当前终端及其子进程读取。

```powershell
$deepseekKey = Read-Host '输入 DeepSeek API Key' -AsSecureString
$env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new('', $deepseekKey).Password
$env:OPENAI_BASE_URL = 'https://api.deepseek.com'
$env:RSA_AUDITOR_API_MODE = 'chat_completions'
$env:RSA_AUDITOR_FAST_MODEL = 'deepseek-flash'
$env:RSA_AUDITOR_DEEP_MODEL = 'deepseek-v4-pro'
```

`OPENAI_API_KEY` 优先；也可以改用 `DEEPSEEK_API_KEY`（仅用于 DeepSeek 官方 HTTPS 端点），或设置 `RSA_AUDITOR_PROVIDER=deepseek` 自动选择官方端点。模型变量未填时，DeepSeek 官方端点默认使用上面两款模型，其他端点默认使用 `gpt-5-mini` 和 `gpt-5`。网络超时可通过 `RSA_AUDITOR_API_TIMEOUT`（秒）覆盖。

## 开发验收

```sh
python -m pip install -e ".[test,parsers,llm]"
pytest -v
```

测试复制样例到临时位置，并在运行时生成测试证书。脱敏、离线网络边界、扫描前后文件摘要、Schema 校验及模型 Mock 均在测试中核对。

## 许可证

项目采用 [Apache License 2.0](LICENSE)。随包分发的 CycloneDX Schema 来源和署名见 [NOTICE](NOTICE) 与 [Schema 来源记录](src/rsa_auditor/resources/schemas/SOURCES.txt)。

扫描边界与安全漏洞报告途径见 [SECURITY.md](SECURITY.md)。
