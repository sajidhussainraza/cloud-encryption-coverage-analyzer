![Cloud Encryption Coverage Analyzer banner](assets/banner.png)

# Cloud Encryption Coverage Analyzer

Scores encryption coverage across cloud resources: at-rest and in-transit encryption, customer-managed keys, key rotation age and weak algorithms.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: Cloud Security | Topics: `cloud-security` `encryption` `kms` `tls` `data-protection` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Checks

| ID | Severity | Finding |
|---|---|---|
| ENC-01 | critical | No encryption at rest |
| ENC-02 | high | No encryption in transit |
| ENC-03 | medium | No customer-managed key |
| ENC-04 | medium | Key rotation older than 365 days |
| ENC-05 | high | Weak cryptographic algorithm |
| ENC-06 | high | Obsolete TLS version |

Risk score per item: critical 40, high 25, medium 12, low 5, capped at 100.
Grades: critical (70+), high (40+), medium (15+), low (1+), clean (0).

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/cloud-encryption-coverage-analyzer.git
cd cloud-encryption-coverage-analyzer
python3 src/cloud_encryption_coverage_analyzer/cli.py --demo
python3 src/cloud_encryption_coverage_analyzer/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

A JSON list of items, each an object with an `id` plus the fields the checks
read. See `examples/sample.json` (one clean item, one risky item). Use
sanitized exports only - never real secrets or credentials.

## Standards mapping

- **CIS Benchmarks (AWS/Azure/GCP)** - Configuration checks modelled here
- **ISO/IEC 27001:2022 A.8.9** - Configuration management
- **NIST SP 800-53** - Control families mapped in docs/standards-mapping.md
- **CSA Cloud Controls Matrix** - Cloud control domains

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before
every assessment. This tool makes it repeatable, testable and
evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. Outputs
support professional judgement; they do not replace a certified auditor,
assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
