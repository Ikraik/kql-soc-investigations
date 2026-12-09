# KQL SOC Investigations

Structured SOC incident investigation reports demonstrating end-to-end threat hunting, log correlation, and incident response methodology using Kusto Query Language (KQL) in Azure Data Explorer (KC7 Cyber). Each case is documented using a standardized 7-section operational reporting format mapped to MITRE ATT&CK and NIST SP 800-61r3.

## Case Index

| # | Case | Threat Chain | Key Telemetry Tables | Report |
| :- | :--- | :--- | :--- | :--- |
| 01 | **CloutHaus Account Compromise** | OSINT recon, brand-impersonation spear-phishing, credential harvesting, mailbox takeover, and sensitive record exfiltration | `Employees`, `Email`, `OutboundNetworkEvents`, `PassiveDns`, `AuthenticationEvents`, `InboundNetworkEvents` | [01-clouthaus-account-compromise.md](reports/01-clouthaus-account-compromise.md) |
| 02 | **The Valdorian Times Compromise (A Scandal in Valdoria)** | Multi-wave recruiter spear-phishing, macro-to-PowerShell drop, scheduled-task persistence, reverse SSH RDP tunneling (`plink.exe`), stored data manipulation, and 7-Zip HTTPS exfiltration | `Employees`, `Email`, `OutboundNetworkEvents`, `FileCreationEvents`, `ProcessEvents` | [02-valdoria-times-compromise.md](reports/02-valdoria-times-compromise.md) |
| 03 | **JoJo's Hospital Double-Extortion Ransomware** | Malvertising redirect chain, Initial Access Broker compromise (`SharkFin7` / Cobalt Strike), plaintext credential theft, access handoff to `LockByte`, bulk patient data exfiltration, and ransomware encryption (321 accounts / 6,420 files) | `Employees`, `FileCreationEvents`, `ProcessEvents`, `OutboundNetworkEvents`, `InboundNetworkEvents`, `PassiveDns`, `AuthenticationEvents` | [03-jojos-hospital-ransomware.md](reports/03-jojos-hospital-ransomware.md) |

## Reporting Standards & Methodology

All reports follow a consistent seven-section SOC structure designed for both technical reviewers and executive stakeholders:

1. **Executive Summary:** High-level impact, root cause, and operational outcome.
2. **Attack Timeline & MITRE ATT&CK Mapping:** Chronological UTC timeline aligned to ATT&CK tactics, techniques, and source tables.
3. **Scope & Asset Baseline:** Affected organization footprint, compromised accounts, host baselines, and blast radius.
4. **Technical Investigation & Log Pivots:** Reproducible KQL queries, decoded commands, false-positive filtering, and pivot rationale.
5. **Indicators of Compromise (IOCs):** Defanged network, identity, file hash, and persistence artifacts (with legitimate Windows LOLBins explicitly separated from hash blocklists).
6. **Containment, Eradication & Recovery Recommendations:** Actionable steps aligned with NIST SP 800-61r3, CISA Cybersecurity Performance Goals (CPGs), CISA #StopRansomware, Microsoft Incident Response Playbooks, and applicable regulatory frameworks (including HIPAA for healthcare PHI exposure).
7. **Investigation Limitations & Follow-Up Queries:** Transparent telemetry boundaries and ready-to-run KQL sweeps for production closure.

## IOC Defanging Convention

All malicious domains, URLs, IP addresses, and email addresses are defanged in prose and IOC tables (`[.]`, `hxxps://`) to prevent accidental clicks. Raw values are preserved inside fenced `kql` and command-line code blocks so queries remain directly executable and match original telemetry verbatim.

## Repository Structure

```text
kql-soc-investigations/
├── README.md
└── reports/
    ├── 01-clouthaus-account-compromise.md
    ├── 02-valdoria-times-compromise.md
    └── 03-jojos-hospital-ransomware.md
```
