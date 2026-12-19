# SOC Blue Team Labs

A miniature SOC built from scratch on Hyper-V and now running on KVM/libvirt on Fedora: Windows (Security log + Sysmon) and Linux telemetry flowing into a Wazuh 5.0 SIEM, custom detection rules, hunting queries, and every case closed with an incident report.

[Português](README.md) | [English](README.en.md)

[![Wazuh rules](https://github.com/matheuslab-bit/soc-blue-team-labs/actions/workflows/wazuh-rules.yml/badge.svg)](https://github.com/matheuslab-bit/soc-blue-team-labs/actions/workflows/wazuh-rules.yml)

## In 30 seconds

- **End-to-end investigations:** simulated activity in the lab → SIEM alert → triage with timeline, hypotheses and correlation → decision → remediation → rule tuning.
- **Custom detections** written as Wazuh XML rules, mapped to MITRE ATT&CK and compared against the default ruleset.
- **Hunting queries** ready to paste into Wazuh Threat Hunting.
- **Only what was executed counts:** each case records the date, the event and rule IDs that actually fired, and what is still unconfirmed.

The case write-ups are in Brazilian Portuguese; rules and queries are commented in English.

**Start here:** [Case 001 — Privileged local account created outside a change window](cases/001-privileged-local-account/README.md) and [Case 002 — Encoded (Base64) PowerShell](cases/002-encoded-powershell/README.md).

## Lab

Three VMs on an isolated internal network, **with no internet route** during the exercises:

```mermaid
flowchart LR
    host["Fedora 45 host<br/>KVM/libvirt · 10.10.10.1<br/>(dashboard access)"]
    sw["Isolated libvirt network lab-soc<br/>10.10.10.0/24 · no NAT"]
    wz["WAZUH5-SRV · 10.10.10.10<br/>Wazuh 5.0 all-in-one"]
    win["WIN-LAB01 · 10.10.10.20<br/>Windows 11 Enterprise<br/>Sysmon + Wazuh agent 5.0.0"]
    lnx["LNX-LAB01 · 10.10.10.30<br/>Ubuntu Server 24.04<br/>OpenSSH + Wazuh agent 5.0.0"]
    host --- sw
    sw --- wz
    sw --- win
    sw --- lnx
    win -- "1514/1515 tcp" --> wz
    lnx -- "1514/1515 tcp" --> wz
```

Versions, sizing, isolation and log collection: [docs/architecture.md](docs/architecture.md).

> **Lab history:**
> - **2026-12-17 — Hyper-V → KVM/libvirt (v2):** the lab was rebuilt with the same topology on **Fedora 45 + KVM/libvirt**, with the isolated network defined as code ([lab/kvm/lab-soc.xml](lab/kvm/lab-soc.xml)). Plan and log (in Portuguese): [docs/migracao-kvm.md](docs/migracao-kvm.md).
> - **2026-12-18 — Wazuh 4.14.11 → 5.0:** new server (WAZUH5-SRV) on the same IP, data moved with `wazuh-migrate.sh`, agents upgraded to 5.0.0. Log and open items (in Portuguese): [docs/migracao-wazuh-5.md](docs/migracao-wazuh-5.md). The NAT adapter used to install WAZUH5-SRV is still to be removed.
>
> Cases 001 and 002 were executed on v1 (Hyper-V, Wazuh 4.14.11).

## Cases

| # | Case | ATT&CK | Sources | Status |
| --- | --- | --- | --- | --- |
| 001 | [Privileged local account outside a change + SSH attempts with a non-existent user](cases/001-privileged-local-account/README.md) | T1087.001, T1136.001, T1098, T1110 | Sysmon EID 1, Security 4720/4732/4733/4726, auth.log | **Executed 2026-11-30** |
| 002 | [Encoded (Base64) PowerShell with hidden window and IEX](cases/002-encoded-powershell/README.md) | T1059.001, T1027, T1564.003 | Sysmon EID 1/11, PowerShell 4104 | **Executed 2026-12-05** |
| 003 | Persistence via scheduled task and Run key | T1053.005, T1547.001 | Sysmon EID 1/13, Security 4698 | Planned |
| 004 | Linux: sudo-enabled user and cron persistence, with FIM | T1136.001, T1548.003, T1053.003 | syscheck (FIM), auth.log | Planned |
| 005 | Defense evasion: security log cleared and audit policy changed | T1070.001, T1562.002 | Security 1102/4719 | Planned |
| 006 | Automated response: SSH brute-force blocking | T1110 + Active Response | auth.log, firewall-drop | Planned |
| 007 | Chained mini-campaign investigated as one incident | Several | All | Planned |

Full plan in the [ROADMAP](ROADMAP.md).

## Detections

| Rule | Level | Detects | ATT&CK | Validated |
| --- | --- | --- | --- | --- |
| [100100](detections/wazuh/local_rules.xml) | 10 | `net.exe`/`net1.exe` adding an account to local Administrators (English and pt-BR group names) | T1098 | 2026-11-30, case 001; repeated 2026-12-17 (v2) |
| [100101](detections/wazuh/local_rules.xml) | 7 | `net.exe`/`net1.exe` creating a local account | T1136.001 | 2026-11-30, case 001; repeated 2026-12-17 (v2) |
| [100200](detections/wazuh/local_rules.xml) | 10 | PowerShell started with `-EncodedCommand` (and abbreviations) + Base64 | T1059.001, T1027 | Did not fire in case 002 (default rule 92057 took the event); fired on 2026-12-17 (v2) with `cmd.exe` as the parent |
| [100201](detections/wazuh/local_rules.xml) | 8 | Script block (4104) with `FromBase64String` or `Invoke-Expression`/`IEX` | T1059.001, T1027 | 2026-12-05, case 002 |

The rules above are in Wazuh 4.x XML format and were validated on 4.14.11. In the move to 5.0, 100100, 100101 and 100200 were not carried over because 5.0 ships equivalent default rules; 100201 is still to be rewritten in the 5.0 format. Details (in Portuguese): [docs/migracao-wazuh-5.md](docs/migracao-wazuh-5.md#5-regras-próprias).

Catalog, design notes and tuning results: [detections/README.md](detections/README.md).

## How I investigate

1. **An alert is not a verdict.** Start from what the alert says, then chase what it doesn't: parent process, user, session, source.
2. **Timelines use log timestamps,** never memory, with clocks synced across hosts.
3. **Correlate on technical keys.** In case 001 a single `logonId` tied account creation, promotion and removal to one session.
4. **Intent vs. effect.** Sysmon shows the command (intent); the Security log shows what changed (effect). Together they prevent wrong conclusions.
5. **Every hypothesis lists evidence for and against,** and the plausible false positive is written down before the decision.
6. **Published evidence is sanitized:** command-line passwords masked, no real data.

## About me

In IT since 2014: Active Directory, Group Policy, Hyper-V, networking, FortiGate, and monitoring with Zabbix and PRTG. Today I work in Tier 2 telecom and VoIP support, used to getting to the root cause in logs and packet captures. This repository documents my Blue Team practice. Other labs: [microsoft-infra-labs](https://github.com/matheuslab-bit/microsoft-infra-labs) and [google-cloud-portfolio](https://github.com/matheuslab-bit/google-cloud-portfolio).

[LinkedIn](https://linkedin.com/in/matheus-s-ti) · [matheus.silva.gcp@gmail.com](mailto:matheus.silva.gcp@gmail.com)

---

Isolated lab with fictitious accounts and data. No production systems, customer data or real credentials were used. All "malicious" activity is benign and reversible.
