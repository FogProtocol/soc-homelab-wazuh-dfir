<p align="center">
  <img src="assets/shield-logo.svg" width="96" height="96" alt="SOC Home Lab Shield Logo" />
</p>

<h1 align="center">SOC Home Lab &amp; Memory Forensics</h1>

<p align="center">
  <strong>Wazuh SIEM Detection Engineering (Ubuntu + auditd) &amp; Volatility 3 Malware Memory Forensics (Cridex)</strong><br />
  <em>Hands-on blue-team detection engineering and volatile memory DFIR lab: custom MITRE ATT&amp;CK-mapped Wazuh rules, kernel-level auditd telemetry, live attack validation, and end-to-end Volatility 3 payload extraction and IOC reporting.</em>
</p>

<p align="center">
  <a href="#-mission-overview"><b>Mission Overview</b></a> •
  <a href="#-threat-context-detection-engineering--memory-triage"><b>Lab Architecture</b></a> •
  <a href="#-custom-detection-rules-mitre-attck-mapped"><b>Detection Rules</b></a> •
  <a href="#-tactical-walkthrough--forensic-evidence"><b>Investigation Walkthrough</b></a> •
  <a href="#-scope--limitations-homelab-vs-production"><b>Honesty &amp; Scope</b></a> •
  <a href="#-architecture--repository-structure"><b>Architecture</b></a> •
  <a href="#-getting-started"><b>Getting Started</b></a> •
  <a href="#-creator--lead-architect"><b>Author</b></a>
</p>

<p align="center">
  <!-- Blue Team & Telemetry Badges -->
  <img src="https://img.shields.io/badge/SIEM-Wazuh_v4.7.5-0055FF?logo=wazuh&logoColor=white" alt="Wazuh v4.7.5" />
  <img src="https://img.shields.io/badge/DFIR-Volatility_3_(v2.28.2)-ef4444?logo=python&logoColor=white" alt="Volatility 3" />
  <img src="https://img.shields.io/badge/Telemetry-auditd_%2B_auth.log-10b981?logo=linux&logoColor=white" alt="auditd + auth.log" />
  <img src="https://img.shields.io/badge/Framework-MITRE_ATT%26CK-f59e0b" alt="MITRE ATT&CK Mapped" />
  <img src="https://img.shields.io/badge/Detection_Rules-4_Validated-22c55e" alt="4 Validated Rules" />
  <img src="https://img.shields.io/badge/C2_IOCs_Extracted-16_Endpoints-8b5cf6" alt="16 C2 IOCs" />
</p>

<p align="center">
  <!-- Infrastructure & License Badges -->
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Host-Ubuntu_26.04_LTS-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 26.04 LTS" />
  <img src="https://img.shields.io/badge/Hypervisor-Oracle_VirtualBox-183A61?logo=virtualbox&logoColor=white" alt="Oracle VirtualBox" />
  <img src="https://img.shields.io/badge/Storage-LVM_43GB-64748b" alt="LVM 43GB" />
  <img src="https://img.shields.io/badge/Sample-cridex.vmem-dc2626" alt="cridex.vmem" />
</p>

> **Lab Verification:** Every rule in `wazuh/local_rules.xml` was validated with `wazuh-analysisd -t`, tested via `wazuh-logtest`, and verified against live simulated events in `/var/ossec/logs/alerts/alerts.log`. All Volatility 3 IOCs were extracted directly from `cridex.vmem` without relying on unverified third-party write-ups.

---

## 🎯 Mission Overview

Modern SOC analysts need two complementary skills: **proactive detection engineering** (turning noisy host logs into high-signal, MITRE-mapped SIEM alerts) and **reactive memory forensics** (pulling injected malware, persistence keys, and C2 endpoints directly out of volatile RAM when disk indicators are scarce).

This repository documents a complete, resource-constrained blue-team lab built on a single headless **Ubuntu 26.04 LTS** VirtualBox VM:
1. **Infrastructure & Storage Engineering**: Expanded root storage online from 18 GB to 43 GB using Linux LVM (`pvcreate`, `vgextend`, `lvextend`, `resize2fs`) to host the full Wazuh All-in-One stack (`Manager`, `Indexer`, `Dashboard`, `Filebeat`) alongside DFIR analysis tooling.
2. **Kernel-Level Telemetry (`auditd`)**: Deployed custom `auditd` rules watching cron persistence, `sudoers` tampering, and `curl`/`wget` execution, wired into Wazuh via `/var/log/audit/audit.log`.
3. **Custom MITRE ATT&CK Detection Rules**: Authored 4 custom XML correlation and filtering rules (`100101`–`100104`) in `local_rules.xml`, turning silent `level 0` audit events and noisy `sudo`/`sshd-session` logs into actionable High/Critical alerts.
4. **Memory-Dump Investigation (Volatility 3)**: Investigated a compromised Windows XP SP3 memory dump (`cridex.vmem`), uncovering PE code injection in `explorer.exe` and `reader_sl.exe`, dumping both 132 KB payloads, and extracting `Run`-key persistence, mutexes, and 16 hardcoded HTTP C2 endpoints.

---

## 🚨 Threat Context: Detection Engineering & Memory Triage

Attackers frequently chain noisy initial access attempts (SSH brute force) with quiet local privilege abuse (`sudo` shell escapes, cron persistence) and **fileless / memory-resident code injection** to evade basic signature scanning.

```
+--------------------------------------------------------------------------------------------------+
|                          TWO-SIDED BLUE-TEAM DEFENSE & INVESTIGATION PIPELINE                    |
+--------------------------------------------------------------------------------------------------+
|                                                                                                  |
|   TRACK 1: PROACTIVE SIEM DETECTION (Wazuh v4.7.5 + auditd on Ubuntu 26.04 LTS)                  |
|   [ auth.log + audit.log ] --> [ Built-in Decoders ] --> [ Custom Rules 100101-100104 ]          |
|   SSH bursts / sudo shells     sshd-session, sudo,       MITRE T1110.001, T1548.003,             |
|   cron & sudoers writes        auditd (key extraction)   T1053.003, T1105 --> High Alerts        |
|                                                                                                  |
|   TRACK 2: REACTIVE MEMORY FORENSICS (Volatility 3 on cridex.vmem)                               |
|   [ Raw RAM Capture ] ------> [ pstree / psscan ] ----> [ malfind RWX + MZ ] --> [ Dump & IOCs ] |
|   Windows XP SP3 x86          explorer.exe (1484)       132 KB injected PEs      Run key,        |
|   (2012-07-22 02:45 UTC)      reader_sl.exe (1640)      WinINet HTTP APIs        2 mutexes,      |
|                                                                                  16 C2 URLs      |
+--------------------------------------------------------------------------------------------------+
```

### Why Custom Rules Matter in Wazuh
- **Eliminating Blind Spots (`level="0"`):** Wazuh decodes `auditd` events via base rule `80700` at severity `level 0`, meaning custom `auditd` keys are silently dropped unless child rules promote them.
- **Reducing Alert Fatigue:** Built-in rule `5402` treats `sudo tail` and `sudo /bin/bash` identically at `level 3`. Rule `100102` selectively escalates interactive shells and privilege/account utilities (`bash`, `sh`, `su`, `visudo`, `usermod`, `passwd`) to `level 10`.
- **Faster Brute-Force Correlation:** Rule `100101` lowers the burst detection window to `5+` invalid-user SSH attempts within `60` seconds from the same IP (`T1110.001`).

---

## 🛡️ Custom Detection Rules (MITRE ATT&CK Mapped)

All rules live in [`wazuh/local_rules.xml`](wazuh/local_rules.xml) and are paired with kernel audit rules in [`wazuh/auditd-homelab.rules`](wazuh/auditd-homelab.rules).

| Rule ID | Level | Log Source | Detection Logic | MITRE ATT&CK | Verified Simulation |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`100101`** | `10` | `/var/log/auth.log` | Frequency correlation: `5+` invalid-user SSH attempts (`5710`) from `<same_source_ip />` in `60s` | `T1110.001` | `for i in 1..6; do ssh fakeuser$i@127.0.0.1; done` |
| **`100102`** | `10` | `/var/log/auth.log` | Child of `5402,5403` matching high-risk `sudo` commands (`/bin/(ba)?sh`, `su`, `visudo`, `usermod`, `passwd`) | `T1548.003` | `sudo /bin/bash -c "id"` |
| **`100103`** | `12` | `/var/log/audit/audit.log` | `audit.key` matching `homelab_cron` or `homelab_sudoers` (`/etc/crontab`, `/etc/cron.d/`, `/etc/sudoers*`) | `T1053.003`, `T1548.003` | `sudo touch /etc/cron.d/homelab_test && sudo rm -f ...` |
| **`100104`** | `8` | `/var/log/audit/audit.log` | `execve` syscall audit (`homelab_nettool`) for `/usr/bin/curl` and `/usr/bin/wget` | `T1105` | `curl --version >/dev/null` |

---

## 🔍 Tactical Walkthrough & Forensic Evidence

### 1. Live Wazuh Alert Validation (`alerts.log` & Dashboard)
> **Key Result:** After validating syntax (`wazuh-analysisd -t`) and restarting `wazuh-manager`, all 4 simulated attack behaviors fired cleanly in `/var/ossec/logs/alerts/alerts.log` and indexed into the Wazuh Dashboard (`rule.groups: homelab`).

<p align="center">
  <img src="assets/01-wazuh-dashboard-alerts.png" width="680" alt="Wazuh Dashboard Custom Homelab Alerts" />
</p>

---

### 2. Volatility 3 Process & Code Injection Triage (`cridex.vmem`)
> **Key Finding:** Cross-checking `windows.pstree` and `windows.psscan` ruled out DKOM-hidden processes, while `windows.malware.malfind` exposed `PAGE_EXECUTE_READWRITE` private VAD regions beginning with `MZ` (`4d 5a 90 00`) inside both `explorer.exe` (`PID 1484`) and `reader_sl.exe` (`PID 1640`).

```text
1484    explorer.exe    0x1460000  0x1480fff  VadS  PAGE_EXECUTE_READWRITE  33  1  pid.1484.vad.0x1460000-0x1480fff.dmp  MZ header
1640    reader_sl.exe   0x3d0000   0x3f0fff   VadS  PAGE_EXECUTE_READWRITE  33  1  pid.1640.vad.0x3d0000-0x3f0fff.dmp   MZ header
```

---

### 3. Extracted Payload Strings, Registry Persistence & IOC Inventory
> **Key Finding:** UTF-16LE string extraction (`strings -el`) on the dumped 132 KB payloads combined with `windows.registry.printkey` and `windows.handles` revealed the full banking-trojan persistence and C2 infrastructure. See the complete write-up in [`dfir/cridex-investigation-report.md`](dfir/cridex-investigation-report.md) and [`dfir/iocs.csv`](dfir/iocs.csv).

| IOC Type | Observed Artifact | Investigation Context |
| :--- | :--- | :--- |
| **Injected PE (`PID 1484`)** | `e00a1143fea8568f5bcbe2793c6b87032ba57f2fdd122266ea799658169d36b2` | SHA-256 of `132 KB` injected payload in `explorer.exe` |
| **Injected PE (`PID 1640`)** | `cbe5f4afd18753839d7e47ee41e6a6c1a1d03e806a77ba7a585ac7b7cad92450` | SHA-256 of `132 KB` injected payload in `reader_sl.exe` |
| **Registry Run Key** | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run\KB00207877.exe` | `"C:\Documents and Settings\Robert\Application Data\KB00207877.exe"` (`02:31:51 UTC`) |
| **Config Keys & Mutexes** | `SOFTWARE\MICROSOFT\WSH\{8149A9A8,9DBBCFAD}`, `XMM00000668`, `XMR8149A9A8` | Open handles in `reader_sl.exe` (`PID 1640`) |
| **Target Browsers & APIs** | `iexplore.exe`, `firefox.exe`, `HttpOpenRequestW`, `HttpSendRequestExW` | WinINet hooking / web-inject strings in dumped PEs |
| **C2 Endpoints (16)** | `http://<IP>:8080/zb/v_01_a/in/` (`110.234.150.163`, `125.19.103.198`, `188.40.0.138`, +13 more) | Hardcoded HTTP C2 callback URLs (full list in [`dfir/iocs.csv`](dfir/iocs.csv)) |

---

## ⚖️ Scope & Limitations: Homelab vs. Production

| Capability | Covered in This Lab? | Technical Scope & Boundaries |
| :--- | :---: | :--- |
| **Host Auth & Privilege Telemetry** | ✅ **YES** | Real-time ingestion of `/var/log/auth.log` (`sshd-session`, `sudo`) and `/var/log/audit/audit.log`. |
| **Custom SIEM Rules & Tuning** | ✅ **YES** | MITRE-mapped XML correlation, field regex filtering, and `wazuh-logtest` verification. |
| **Volatile RAM Malware Extraction** | ✅ **YES** | End-to-end Volatility 3 process, VAD, handle, registry, and string forensics on `cridex.vmem`. |
| **Multi-Host Lateral Telemetry** | ⚠️ **Partial** | Single-node lab (`agent 000` active; `kali` agent offline); rules scale directly to remote agents. |
| **Live Packet Capture (PCAP)** | ❌ **NO** | Offline RAM analysis (`cridex.vmem` on Windows XP doesn't use `windows.netscan`); C2 IPs recovered from memory strings. |

---

## 🏗️ Architecture & Repository Structure

```text
soc-homelab-wazuh-dfir/
├── assets/
│   └── shield-logo.svg              # Project SVG emblem (add dashboard screenshots here)
├── wazuh/
│   ├── auditd-homelab.rules         # Kernel audit rules (cron, sudoers, curl/wget execve)
│   ├── ossec-localfile.xml          # Wazuh <localfile> ingestion block for audit.log
│   └── local_rules.xml              # 4 custom MITRE ATT&CK rules (100101–100104)
├── dfir/
│   ├── cridex-investigation-report.md  # Full Volatility 3 case report & timeline
│   └── iocs.csv                     # Machine-readable IOC inventory (hashes, keys, 16 C2 URLs)
├── LICENSE                          # MIT License
└── README.md
```

---

## 🚀 Getting Started

### Track 1: Deploy the `auditd` + Wazuh Rules (Ubuntu)

1. Install `auditd` and deploy the kernel rules:
   ```bash
   sudo apt update && sudo apt install -y auditd audispd-plugins
   sudo cp wazuh/auditd-homelab.rules /etc/audit/rules.d/homelab.rules
   sudo augenrules --load && sudo auditctl -l
   ```

2. Add the `<localfile>` block from `wazuh/ossec-localfile.xml` into `/var/ossec/etc/ossec.conf` and copy the custom rules:
   ```bash
   sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
   sudo cp wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

3. Validate safely in `wazuh-logtest` or trigger controlled local events and inspect `/var/ossec/logs/alerts/alerts.log`.

---

### Track 2: Reproduce the Volatility 3 Investigation

1. Create an isolated Python environment and install Volatility 3:
   ```bash
   mkdir -p ~/dfir-lab && cd ~/dfir-lab
   python3 -m venv vol3-env && source vol3-env/bin/activate
   pip install --upgrade pip volatility3
   ```

2. Download the public `cridex.vmem` sample and run triage:
   ```bash
   curl -L -o cridex.vmem https://huggingface.co/datasets/jhenning/dfir-validation-data/resolve/main/cridex.vmem
   vol -f cridex.vmem windows.info
   vol -f cridex.vmem windows.pstree
   vol -f cridex.vmem windows.psscan
   mkdir -p extracted
   vol -f cridex.vmem -o ./extracted windows.malware.malfind --pid 1640 --dump
   vol -f cridex.vmem -o ./extracted windows.malware.malfind --pid 1484 --dump
   sha256sum extracted/*.dmp
   strings -el extracted/*.dmp | grep -Ei "http|\.exe|software"
   vol -f cridex.vmem windows.handles --pid 1640
   vol -f cridex.vmem windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
   ```

---

## ⚡ Creator & Lead Architect

<div align="center">
  <p><strong>Conceived, Engineered &amp; Investigated by</strong></p>
  <h2><a href="https://github.com/FogProtocol">Gagan H S</a></h2>
  <p>
    <em>SOC Detection Engineering • Volatile Memory Forensics • Blue-Team Infrastructure</em>
  </p>
  <p>
    <code>"Noisy alerts hide real intrusions, and memory never lies. Build detections that cut through noise, and follow the artifacts straight into RAM."</code>
  </p>
</div>

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).  
Maintained by **[FogProtocol](https://github.com/FogProtocol)**.
