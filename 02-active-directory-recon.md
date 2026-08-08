# Exercise 2 — Active Directory Recon & Execution Detection

**MITRE ATT&CK:** [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1027](https://attack.mitre.org/techniques/T1027/), [T1053.005](https://attack.mitre.org/techniques/T1053/005/)  
**Detected by:** Windows Event Log / Sysmon (Event ID 1)

## Scenario

An attacker establishes initial access on a domain-joined endpoint (`WIN-VICTIM.lab.local`), performs Active Directory reconnaissance, runs Base64-obfuscated PowerShell commands, and creates a scheduled task for local persistence.

- **Attacker Context:** `LAB\Administrator`
- **Target Endpoint:** `WIN-VICTIM.lab.local`
- **Telemetry Source:** Microsoft-Windows-Sysmon/Operational

---

## Attack Execution & Detection Artifacts

### 1. Active Directory Group Discovery
The attacker queries the domain to enumerate high-privilege groups using `net.exe`.

**Command Executed:**
`net group "Domain Admins" /domain`

**Key Log Fields (Sysmon Event ID 1):**

| Field | Value | Meaning |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\net.exe` | Binary executed |
| `CommandLine` | `"C:\Windows\system32\net.exe" group "Domain Admins" /domain` | Domain Admin group enumeration |
| `ParentImage` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Parent shell initiating request |
| `User` | `LAB\Administrator` | Context under which command ran |

---

### 2. Base64-Encoded Command Execution
The attacker passes a Base64-encoded string into PowerShell to bypass basic string checks.

**Command Executed:**
`powershell.exe -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAA...`

**Key Log Fields (Sysmon Event ID 1):**

| Field | Value | Meaning |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | PowerShell process launched |
| `CommandLine` | `powershell.exe -EncodedCommand VwByAG...` | Obfuscated command execution |
| `IntegrityLevel` | `High` | Elevated administrative execution |
| `Hashes` | `SHA256=1C84C8632C5692569F...` | Unique hash of process binary |

---

### 3. Scheduled Task Creation
The attacker configures local persistence by creating a daily scheduled task.

**Command Executed:**
`schtasks.exe /create /tn UpdaterTask /tr "cmd.exe /c calc.exe" /sc daily /st 09:00`

**Key Log Fields (Sysmon Event ID 1):**

| Field | Value | Meaning |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\schtasks.exe` | Task Scheduler utility |
| `CommandLine` | `"C:\Windows\system32\schtasks.exe" /create /tn UpdaterTask...` | Persistence task parameters |
| `ParentImage` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Parent shell creating task |

---

## Response & Mitigation

1. **Active Directory Monitoring:** Flag built-in recon commands (`net group`, `net user /domain`) originating from unexpected processes or accounts.
2. **Decode Base64 at Ingestion:** Deploy SIEM rules to automatically flag and decode `-EncodedCommand` flags in PowerShell invocations.
3. **Constrain Persistence Pathways:** Restrict task creation permissions via GPO and monitor Sysmon Event ID 1 (`schtasks.exe`) and Security Event ID 4698.
4. **Endpoint Hardening:** Enable PowerShell Script Block Logging (Event ID 4104) to capture de-obfuscated code blocks in memory.
