# DFIR Investigation Report: Cridex Memory Forensics (`cridex.vmem`)

**Analyst:** Gagan H S ([FogProtocol](https://github.com/FogProtocol))  
**Tooling:** Volatility 3 Framework `2.28.2` on Ubuntu 26.04 LTS  
**Target Image:** `cridex.vmem` (Windows XP SP3 x86, Build `2600.xpsp.080413-2111`)  
**Memory Capture Time:** `2012-07-22 02:45:08 UTC`

---

## 1. Executive Summary

Memory forensics triage of `cridex.vmem` identified an active **Cridex banking trojan** infection running under user `Robert`. Although `windows.pstree` and `windows.psscan` showed no hidden or unlinked processes, `windows.malware.malfind` detected `PAGE_EXECUTE_READWRITE` private memory regions containing injected Windows PE executables (`MZ` header `4d 5a 90 00`) inside both `explorer.exe` (`PID 1484`) and `reader_sl.exe` (`PID 1640`). Dumping and analyzing those payloads, alongside registry hive and handle inspection, recovered `Run`-key persistence (`KB00207877.exe`), configuration keys (`WSH\8149A9A8`, `WSH\9DBBCFAD`), two mutexes, browser targets (`iexplore.exe`, `firefox.exe`), and 16 hardcoded HTTP C2 callback URLs on port `8080`.

---

## 2. Investigation Workflow & Evidence

### 2.1 System & Process Baseline (`windows.info`, `windows.pstree`, `windows.psscan`)
- Confirmed OS via `windows.info`: Windows XP SP3 x86 (`Is64Bit: False`, `IsPAE: True`, `NTBuildLab: 2600.xpsp.080413-2111`).
- Cross-checked `windows.pstree` against `windows.psscan`: no DKOM-unlinked or exited processes.
- User-session chain: `explorer.exe` (`PID 1484`, launched `02:42:36 UTC`) -> `reader_sl.exe` (`PID 1640`, `"C:\Program Files\Adobe\Reader 9.0\Reader\Reader_sl.exe"`, launched `02:42:36 UTC`).

### 2.2 Code Injection Hunting (`windows.malware.malfind`)
- `explorer.exe` (`PID 1484`): injected PE at `0x1460000–0x1480fff` (`VadS`, `PAGE_EXECUTE_READWRITE`, `132 KB`), SHA-256 `e00a1143fea8568f5bcbe2793c6b87032ba57f2fdd122266ea799658169d36b2`.
- `reader_sl.exe` (`PID 1640`): injected PE at `0x3d0000–0x3f0fff` (`VadS`, `PAGE_EXECUTE_READWRITE`, `132 KB`), SHA-256 `cbe5f4afd18753839d7e47ee41e6a6c1a1d03e806a77ba7a585ac7b7cad92450`.

### 2.3 Handles, Registry Persistence & Strings (`windows.handles`, `windows.registry.printkey`, `strings`)
- **Registry Run Key:** `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run` modified at `2012-07-22 02:31:51 UTC` with `KB00207877.exe` = `"C:\Documents and Settings\Robert\Application Data\KB00207877.exe"`.
- **Open Handles (`PID 1640`):**
  - Registry Keys: `USER\S-1-5-21-789336058-261478967-1417001333-1003\SOFTWARE\MICROSOFT\WSH\8149A9A8` and `...\9DBBCFAD`
  - Mutexes: `XMM00000668`, `XMR8149A9A8`
- **API & Network Strings:** ASCII `HttpOpenRequestW`, `HttpSendRequestExW`, `HttpQueryInfoA`, plus UTF-16LE browser targets (`iexplore.exe`, `firefox.exe`) and 16 C2 URLs (`http://<IP>:8080/zb/v_01_a/in/`).

---

## 3. Attack Timeline

| Timestamp (UTC) | Event | Source Plugin |
| :--- | :--- | :--- |
| `2012-07-22 02:31:51` | Persistence key `KB00207877.exe` written to `NTUSER.DAT\...\Run` | `windows.registry.printkey` |
| `2012-07-22 02:42:31` | System boot (`smss.exe` -> `csrss.exe` / `winlogon.exe`) | `windows.pstree` |
| `2012-07-22 02:42:36` | `explorer.exe` (`PID 1484`) and `reader_sl.exe` (`PID 1640`) start; injected PE payloads active in RWX memory | `windows.pstree`, `windows.malware.malfind` |
| `2012-07-22 02:45:08` | Volatile memory snapshot captured (`cridex.vmem`) | `windows.info` |

---

## 4. Recommended Containment & Remediation
1. **Network Containment:** Isolate host and block outbound TCP `8080` to all 16 C2 IP addresses in [iocs.csv](iocs.csv).
2. **Host Eradication:** Terminate `explorer.exe` (`PID 1484`) and `reader_sl.exe` (`PID 1640`) or re-image the system from a known-good baseline.
3. **Persistence Cleanup:** Delete `C:\Documents and Settings\Robert\Application Data\KB00207877.exe` and remove the `Run` and `SOFTWARE\MICROSOFT\WSH\{8149A9A8,9DBBCFAD}` keys.
4. **Credential Reset:** Reset user `Robert` passwords and audit any financial/browser sessions initiated around `2012-07-22 02:31–02:45 UTC`.
