# Security Operations Center (SOC) Detection Home Lab

A hands-on lab built to practice attack simulation, detection engineering, and incident response mapped to the MITRE ATT&CK framework.

## Lab Architecture

| Host | Role | OS | IP / Domain |
| --- | --- | --- | --- |
| Wazuh Manager | SIEM Manager | Ubuntu Server | `192.168.12.49` |
| ubuntu-victim | Target Linux Endpoint | Ubuntu Server | `192.168.12.43` |
| Active Directory DC | Domain Controller | Windows Server 2022 | `lab.local` |
| WIN-VICTIM | Target AD Endpoint | Windows Server 2022 | `WIN-VICTIM.lab.local` |
| Kali Linux | Attacker System | Kali Linux | `192.168.12.246` |

## Skills Demonstrated

- Deploying and configuring Wazuh SIEM & Sysmon profiles
- Simulating real-world attacks (Hydra brute-forcing, AD recon, PowerShell obfuscation, Task Scheduler persistence)
- Extracting evidence from log fields (`CommandLine`, `ParentImage`, `Hashes`)
- Mapping detections directly to MITRE ATT&CK techniques
- Writing clear SOC incident response documentation

## Completed Exercises

| # | Scenario | Technique | Status |
| --- | --- | --- | --- |
| 1 | [SSH Brute Force Detection](01-ssh-bruteforce.md) | T1110 | Done |
| 2 | [AD Recon & Execution Detection](02-active-directory-recon.md) | T1069.002, T1027, T1053.005 | Done |
| 3 | Nmap Port Scan Discovery | T1046 | Planned |
| 4 | File Integrity Monitoring | T1565 | Planned |
