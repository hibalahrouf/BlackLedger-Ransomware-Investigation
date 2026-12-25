# OPERATION BLACK LEDGER — Analyse mémoire (Volatility 3)

**Date d'analyse :** 2026-12-21
**Case Number :** BLACK-LEDGER-20261220
**Evidence ID :** INC-RAM-001
**Source :** WS07_RAM_01.mem (4 GiB)
**SHA-256 :** 0035FF50331D4AC5F3EA70294107ADFA7E1FBC932F9AD88FABB0861C07733EEB
**Outil :** Volatility 3 Framework 2.28.2
**Host :** DESKTOP-I7MVVJO (192.168.56.20)
**Statut :** Post-incident

---

## 1. Processus clés

| PID | PPID | Processus | Créé (UTC) | Interprétation |
|---|---|---|---|---|
| 1228 | 640 | svchost.exe | 2026-12-20 16:07:57 | Task Scheduler (schedsvc.dll) — T1053.005 |
| 1764 | 1228 | powershell.exe | 2026-12-20 19:34:13 | Chargeur Sandcat (inject.ps1) |
| 6912 | 1228 | MicrosoftEdgeUpdate | 2026-12-20 19:35:58 | Bruit de fond |
| 7832 | 1228 | taskhostw.exe | 2026-12-20 19:35:58 | Bruit de fond |
| 5672 | 3608 | cmd.exe | 2026-12-20 19:50:16 | Post-capture |

### Ligne de commande PID 1764

    powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\Users\WINDOW~1\AppData\Local\Temp\AtlasTemp\inject.ps1

---

## 2. Persistance — Task Scheduler

svcscan PID 1228 : SERVICE_AUTO_START, SERVICE_RUNNING, svchost.exe -k netsvcs -p ... schedsvc.dll
→ Planificateur de tâches → T1053.005

---

## 3. C2 — Connexion réseau

netscan : 192.168.56.20:49946 → 192.168.56.10:8888 ESTABLISHED PID 1764 2026-12-20 19:35:31 UTC
→ T1071.001

---

## 4. Injection mémoire — Reflective Code Loading

malfind PID 1764 : 0x2d06c400000 0x2d06c40ffff VadS PAGE_EXECUTE_READWRITE 8 pages
vadinfo PID 1764 : 0x2d06c400000 (8 pages) + 0x2d06c9c0000 (1495 pages) RWX
→ T1620

---

## 5. TTP confirmés

| TTP | Description | Preuve |
|---|---|---|
| T1053.005 | Scheduled Task | svchost.exe PID 1228 = Task Scheduler → powershell.exe PID 1764 |
| T1059.001 | PowerShell | cmdline PID 1764 : inject.ps1 |
| T1620 | Reflective Code Loading | malfind/vadinfo PID 1764 RWX |
| T1071.001 | Web Protocols (C2) | netscan PID 1764 → 192.168.56.10:8888 |

---

## 6. Conclusion

Le Task Scheduler (svchost.exe PID 1228, schedsvc.dll) lance powershell.exe PID 1764 à 19:34:13 UTC avec inject.ps1. Le processus charge le shellcode Sandcat en mémoire (T1620) et établit une connexion C2 vers 192.168.56.10:8888 à 19:35:31 UTC (T1071.001). Persistance confirmée par Task Scheduler (T1053.005).
