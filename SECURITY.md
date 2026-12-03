# Security Policy

## What scanning reads and writes

- `scan` treats the checkout as read-only input for local static analysis. TLS evidence comes from local certificates and configuration.
- The scan root must be an ordinary local directory. Traversal skips symbolic links, Windows reparse points such as junctions, and non-regular files. Regular input files may have hard links. Outputs must resolve outside the target. Atomic report writes replace the destination directory entry and protect other paths that share its existing inode. These safeguards assume a stable local filesystem.
- For a regular `.key` file, the scanner uses filesystem metadata to record its presence and location. It leaves the file contents unread. The certificate scanner extracts public X.509 certificates and recognizes PEM private-key headers.
- Scanning and CBOM validation run locally by default. `--no-llm` keeps model review disabled. Optional Semgrep uses bundled rules with metrics and version checks disabled.

## Optional model review

`--llm` sends bounded finding evidence to the configured provider only after local redaction. This pattern-based filter covers recognized PEM private-key blocks, tokens, credential-bearing URLs, and long hexadecimal key strings. Use offline mode for material that must stay local. The optional audit cache stores validated audit decisions.

## Waivers and SARIF

A waiver policy is a local input for reporting and gate evaluation. Waiver details stay in the audit reports. SARIF uses sanitized findings, repository-relative locations, and a generic justification for active waivers. GitHub Code Scanning upload runs only on an explicit workflow dispatch with `upload_sarif` enabled.

## Report a vulnerability

Use **Report a vulnerability** when the repository offers private reporting. For ordinary bugs, questions, or a request for a private contact, use Issues. Keep vulnerability details in the private report. [Security Advisories](https://github.com/chanshiyu0721/rsa-auditor/security/advisories) · [GitHub Issues](https://github.com/chanshiyu0721/rsa-auditor/issues) · [GitHub private reporting guidance](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

In the private report, include the affected version or commit, operating system, affected command, observed and expected behavior, and potential impact. Use a minimal example with synthetic inputs. Keep real credentials, private keys, customer data, and unsanitized reports out of the submission.
