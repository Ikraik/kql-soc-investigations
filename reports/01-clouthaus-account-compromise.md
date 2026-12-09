# SOC Incident Investigation Report: CloutHaus Account Compromise

**Author:** Nikhil Nagarajan  
**Incident Type:** Spear-Phishing, Credential Harvesting, Account Takeover, and Email Exfiltration  
**Affected Organization:** CloutHaus (`clouthaus[.]com`)  
**Primary Scope:** Influencer Partner Afomiya Storm (`afstorm` / `OQPA-DESKTOP` / `10.10.0[.]3`)  
**Platform & Query Language:** KC7 Cyber (Azure Data Explorer / KQL)  
**Status:** Complete

## 1. Executive Summary

An external threat actor targeted CloutHaus Influencer Partner Afomiya Storm using open-source intelligence (OSINT) collected from her public Instagram activity. An initial social engineering attempt against her personal Gmail account failed because two-factor authentication (2FA) was enabled. The attacker then pivoted to her corporate CloutHaus account (`afomiya_storm@clouthaus[.]com`), which lacked MFA (`mfa_enabled: False`). Using a spoofed Dior brand partnership lure, the attacker harvested her corporate credentials via a fake login portal (`super-brand-offer[.]com`), authenticated to `MAIL-SERVER01` from an external IP (`182.45.67[.]89`), conducted further profiling, and exfiltrated sensitive personal, banking, and tax records to `noreply@influencer-deals[.]net`.

## 2. Attack Timeline & MITRE ATT&CK Mapping

| Timestamp (UTC) | Stage | MITRE ATT&CK | Source Table | Event Summary |
| :--- | :--- | :--- | :--- | :--- |
| Pre-compromise | Reconnaissance | T1593.001 (Social Media) | OSINT / Instagram | Victim exposed security-question answers via Instagram Stories Q&A and apartment location (City Center Apartments) via photos; personal Gmail takeover failed due to 2FA. |
| 2025-03-31 10:20:34 | Resource Development | T1583.001 (Domains) | PassiveDns | Domain `super-brand-offer[.]com` resolved to attacker IP `198.51.100[.]12` (shared with `dior-partners[.]com` and `influencer-deals[.]net`). |
| 2025-04-03 (Pre-click) | Initial Access (Delivery) | T1566.002 (Spearphishing Link) | Email | Spoofed Dior partnership email sent from `collabs@dior-partners[.]com` to `afomiya_storm@clouthaus[.]com`. |
| 2025-04-03 11:20:00 | Initial Access (Click) | T1566.002 (Spearphishing Link) | OutboundNetworkEvents | Host `10.10.0[.]3` accessed phishing link `hxxps://super-brand-offer[.]com/login` using Firefox 51.0. |
| 2025-04-03 11:20:02 | Credential Access | T1566.002 (Spearphishing Link: Credential Harvest) | OutboundNetworkEvents | Victim submitted corporate credentials via URL query string (`hxxps://super-brand-offer[.]com/login?username=afstorm&password=**********`). |
| Post-harvest | Initial Access / Persistence | T1078 (Valid Accounts) | AuthenticationEvents | External IP `182.45.67[.]89` authenticated as `afstorm` on `MAIL-SERVER01` using an anomalous legacy MSIE 5.0 User Agent. |
| Post-compromise | Reconnaissance | T1593.002 (Search Engines) | InboundNetworkEvents | Threat actor (`182.45.67[.]89`) ran targeted profiling and physical-location lookups on the victim. |
| Post-compromise | Collection / Exfiltration | T1114.002 (Remote Email Collection); T1114.003 (Suspected Forwarding) | Email | Sensitive emails (personal, bank, tax, receipts) forwarded from `afomiya_storm@clouthaus[.]com` to `noreply@influencer-deals[.]net`. |

## 3. Target Profile & Initial Exposure

### 3.1 Subject & Account Baseline

- **Subject:** Afomiya Storm (Age 25, Washington, DC; fashion and lifestyle influencer producing "Get Ready with Me" videos, "Day in my Life" vlogs, and sponsored brand content).
- **Personal Account:** `afomiya.storm@gmail[.]com` (protected by 2FA; initial social engineering attempt failed).
- **Corporate Account:** `afomiya_storm@clouthaus[.]com` | Username: `afstorm` | Role: Influencer Partner | Internal IP: `10.10.0[.]3` | Hire Date: `2024-10-10` | MFA Enabled: `False`.

```kql
Employees
| where name contains "afomiya"
```

### 3.2 OSINT & Social Media Exposure

Public Instagram activity exposed standard security-question answers and physical location data before the phishing lure arrived:

- **Security Question Leaks (Instagram Stories Q&A):** Childhood pet (Arsema), hometown (Washington DC), mother's maiden name (Kidus), and first school (Lalibela High).
- **Physical Residence Exposure:** Apartment photos and visible building amenities revealed her residence as City Center Apartments.

## 4. Technical Investigation & Log Pivots

### 4.1 Phishing Delivery & Credential Harvesting

Querying email logs confirmed a targeted brand-impersonation lure tailored to her influencer profile:

```kql
Email
| where recipient == "afomiya_storm@clouthaus.com" or recipient == "afomiya.storm@gmail.com"
| where subject contains "dior" or links contains "dior"
```

- **Sender:** `collabs@dior-partners[.]com`
- **Subject:** `[EXTERNAL] Exclusive Partnership Opportunity with Dior`
- **Payload Link:** `hxxps://super-brand-offer[.]com/login`

Pivoting to outbound network traffic confirmed user interaction and credential submission within two seconds:

```kql
OutboundNetworkEvents
| where url contains "super-brand-offer.com"
```

- **Source IP & User Agent:** `10.10.0[.]3` (`Mozilla/5.0 (Windows NT 10.0; rv:51.0) Gecko/20100101 Firefox/51.0`).
- **11:20:00 UTC:** Initial GET request to `hxxps://super-brand-offer[.]com/login`.
- **11:20:02 UTC:** Credential submission exposed in query parameters (`username=afstorm&password=**********`).

### 4.2 Infrastructure Expansion (Passive DNS)

Pivoting from the phishing domain in `PassiveDns` exposed a broader cluster of attacker-controlled domains across two IP addresses:

```kql
PassiveDns
| where domain contains "super-brand-offer.com"
```

```kql
PassiveDns
| where ip contains "198.51.100.12"
| distinct domain
```

```kql
PassiveDns
| where ip contains "182.45.67.89"
| distinct domain
```

- **Hosting IP `198.51.100[.]12`:** Associated with three malicious domains: `super-brand-offer[.]com`, `dior-partners[.]com`, and `influencer-deals[.]net`.
- **Attacker IP `182.45.67[.]89`:** Resolved to two overlapping domains (`dior-partners[.]com` and `influencer-deals[.]net`), confirming infrastructure linkage.

| IP Address | Geolocation | Network Block |
| :--- | :--- | :--- |
| `182.45.67[.]89` | Jinan, Shandong, China (CN), Asia | `182.45.0.0/17` |

### 4.3 Authentication Analysis & Benign Baseline Filtering

Reviewing `AuthenticationEvents` for `afstorm` surfaced three source IPs and password hash `a2feaddef8e617fa9cf861b3b49b1dd5`:

```kql
AuthenticationEvents
| where username == "afstorm"
```

| Source IP | Hostname | User Agent | Assessment |
| :--- | :--- | :--- | :--- |
| `10.10.0[.]3` | `OQPA-DESKTOP` | `Mozilla/5.0 (Windows NT 10.0; rv:51.0) Gecko/20100101 Firefox/51.0` | Benign corporate LAN baseline (RFC 1918 private `10.0.0.0/8` range). |
| `109.52.231[.]254` | `OQPA-DESKTOP` | `Mozilla/5.0 (Windows NT 10.0; rv:51.0) Gecko/20100101 Firefox/51.0` | Likely benign remote/residential baseline. Publicly routable IP sharing the victim's workstation hostname and Firefox 51.0 User Agent, with no `PassiveDns` links to attacker infrastructure. In production, confirm via GeoIP/ASN lookup and login-time checks, since User Agents can be spoofed. |
| `182.45.67[.]89` | `MAIL-SERVER01` | `Mozilla/5.0 (compatible; MSIE 5.0; Windows NT 5.2; Trident/4.1)` | Malicious. External IP tied to attacker domains in `PassiveDns` with an anomalous legacy User Agent targeting the mail server directly. |

### 4.4 Attacker Reconnaissance & Stalking Profile

Filtering `InboundNetworkEvents` for `182.45.67[.]89` revealed targeted intelligence gathering across three risk categories:

```kql
InboundNetworkEvents
| where src_ip == "182.45.67.89"
```

- **Physical Location & Stalking Risk:** Lookups targeting her home address, gym address, favorite brunch spots, Starbucks order, reverse image searches on her apartment (City Center Apartments), how to extract locations from Instagram Stories, and "how to accidentally meet up with client."
- **Financial & Business Intelligence:** Queries covering net worth, Venmo history, cost to hire the client, and her agent's email and hiring details.
- **Personal & Reputation Profiling:** Searches for a secret boyfriend, deleted tweet archive, scandal apology, dog's name, high school yearbook, skincare routine, brand of leggings, WhatsApp history, fake friendship details, and horoscope.

### 4.5 Data Exfiltration

Querying outbound mail from the compromised corporate mailbox confirmed unauthorized data forwarding to an attacker-controlled domain:

```kql
Email
| where sender contains "afomiya_storm@clouthaus.com"
| where subject contains "FW" or subject contains "Forward"
| where recipient contains "influencer-deals"
```

- **Exfiltration Destination:** `noreply@influencer-deals[.]net`.
- **Compromised Data Types:** Personal records, banking information, tax documents, and financial receipts.

## 5. Indicators of Compromise (IOCs)

| Type | Value (Defanged) | Context |
| :--- | :--- | :--- |
| Domain | `super-brand-offer[.]com` | Credential harvesting portal |
| Domain | `dior-partners[.]com` | Spoofed phishing sender domain |
| Domain | `influencer-deals[.]net` | Exfiltration destination domain |
| URL | `hxxps://super-brand-offer[.]com/login` | Phishing login page |
| Email | `collabs@dior-partners[.]com` | Phishing sender address |
| Email | `noreply@influencer-deals[.]net` | Exfiltration recipient address |
| IPv4 | `198.51.100[.]12` | Phishing infrastructure hosting IP |
| IPv4 | `182.45.67[.]89` | Attacker source IP (Jinan, China) accessing `MAIL-SERVER01` |
| Credential Artifact | `a2feaddef8e617fa9cf861b3b49b1dd5` | Compromised `afstorm` password hash (rotate immediately) |

## 6. Containment, Eradication & Account Recovery Recommendations

The response and recovery steps below align with [NIST SP 800-61r3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf) (Respond and Recover functions), [Microsoft Defender for Office 365 compromised email account guidance](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account), and [CISA Cybersecurity Performance Goals (CPGs)](https://www.cisa.gov/cybersecurity-performance-goals-cpgs).

### 6.1 Immediate Containment (Cut Off Access)

- **Disable Account and Revoke Active Sessions:** Temporarily disable the `afstorm` account during triage, then revoke all active sign-in sessions, refresh tokens, and OAuth consents on `MAIL-SERVER01`. Resetting a password alone does not terminate an active authenticated session.
- **Out-of-Band Credential Reset:** Force a strong, unique password reset for `afstorm` (twice if synced to on-premises Active Directory to mitigate pass-the-hash risk), delete any existing app passwords, and deliver the reset instructions out of band (by phone or in person, never through the compromised mailbox).
- **Preserve Evidence Before Remediation:** Export full authentication logs, message traces, and mailbox rule configurations before deleting attacker artifacts so chain of custody stays intact for compliance, insurance, or law-enforcement review.

### 6.2 Eradication & Persistence Cleanup

- **Audit and Purge Hidden Mailbox Rules:** Inspect `afomiya_storm@clouthaus[.]com` for hidden inbox rules (rules that forward, redirect, delete, or hide messages) and external SMTP forwarding settings pointing to `noreply@influencer-deals[.]net`.
- **Review MFA Methods and App Consents:** Audit registered authentication methods, trusted devices, and third-party OAuth app grants on the account, removing any unfamiliar entries the attacker could use to re-enter.
- **Block Attacker Infrastructure:** Block `198.51.100[.]12`, `182.45.67[.]89`, and all three attacker domains (`super-brand-offer[.]com`, `dior-partners[.]com`, `influencer-deals[.]net`) at the email gateway, DNS sinkhole, and perimeter firewall.
- **Endpoint Scan:** Run a full antivirus and EDR scan on `OQPA-DESKTOP` (`10.10.0[.]3`) prior to returning the account to normal operation to rule out credential-stealing malware or secondary payloads.

### 6.3 Account Recovery & Stakeholder Notification

- **Controlled Re-Enablement:** Re-enable `afstorm` only after MFA enrollment is verified, persistence rules are cleared, and password reuse across personal accounts (`afomiya.storm@gmail[.]com`, banking, and financial portals) has been rotated.
- **Mailbox Integrity and Sent Items Audit:** Inspect Sent Items and Deleted Items to verify the attacker did not pivot to coworkers, brand sponsors, or talent agents from the compromised mailbox, and restore any purged business emails.
- **Physical Safety, Financial & Legal Escalation:** Brief Afomiya Storm immediately on physical stalking risks stemming from exposed residence (City Center Apartments) and daily routine intel, recommend financial and credit monitoring for the exfiltrated banking and tax records, and engage legal counsel to evaluate breach-notification obligations.

### 6.4 Long-Term Hardening & Governance (Root Cause Remediation)

- **Mandatory Phishing-Resistant MFA (CISA CPG 2.H):** Enforce MFA across all CloutHaus employee and Influencer Partner accounts, prioritizing phishing-resistant methods (FIDO2/WebAuthn security keys or passkeys) over SMS or password-only authentication.
- **Email Authentication & Legacy Protocol Controls:** Enforce SPF, DKIM, and DMARC (`p=reject`) to limit brand spoofing, disable legacy authentication protocols, and configure SOC alerts for anomalous legacy User Agents (such as MSIE 5.0 accessing `MAIL-SERVER01`) and newly created external forwarding rules.
- **Recovery & OPSEC Standards:** Replace static knowledge-based security questions (compromised via Instagram Stories Q&As) with MFA-backed account recovery workflows, and establish OPSEC guidance for Influencer Partners covering real-time location sharing and out-of-band verification for brand partnership offers.

## 7. Investigation Limitations & Follow-Up Queries

Because the lab environment was closed before secondary scoping queries were exported, the following items were not recorded in this draft and represent standard production follow-ups:

- **Blast Radius Verification:** A tenant-wide sweep was not executed during this session to confirm whether other CloutHaus employees received the phishing lure or accessed attacker domains. Production queries:

```kql
Email
| where sender contains "dior-partners.com"
   or sender contains "influencer-deals.net"
   or links contains "super-brand-offer.com"
| distinct recipient
```

```kql
OutboundNetworkEvents
| where url contains "super-brand-offer.com"
   or url contains "dior-partners.com"
   or url contains "influencer-deals.net"
| distinct src_ip
```

- **Secondary Timestamps & Exfiltration Count:** Exact UTC timestamps for email delivery, unauthorized login, recon window, and forwarded message count were not exported before lab teardown. In production, export full timeline rows and inspect mail-server audit logs to distinguish manual forwarding (T1114.002) from persistent inbox rules (T1114.003).
