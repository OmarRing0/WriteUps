<p align="center">
  <img src="assets/hero-writeups.svg" alt="OmarRing0 // WriteUps — Reverse Engineering & Malware Analysis Archive" width="100%" />
</p>

<p align="center">
  <a href="#malware-analysis"><strong>01 // Malware Analysis</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#guides--teardowns"><strong>02 // Guides &amp; Teardowns</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#crackmes--keygens"><strong>03 // CrackMes &amp; Keygens</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://omarring0.github.io"><strong>Portfolio</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/OmarRing0/SysTorch"><strong>SysTorch</strong></a>
</p>

Reverse engineering notes, malware teardowns, custom packer dumps, and crackme solves by **Omar Salah (`OmarRing0`)**. Every write-up here is synced live to [omarring0.github.io](https://omarring0.github.io).

---

## Malware Analysis

<p align="center">
  <img src="assets/section-malware.svg" alt="01 // Malware Analysis" width="100%" />
</p>

| Write-Up | Family / Type | Protection | Key Findings | Tools | Detection |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [**SimpleRemoter v1.3.9 (Gh0st RAT)**](./SimpleRemoter-RAT-Analysis/) | Trojan / RAT (`SimpleRemoter`) | Unpacked x64 C++ (FFmpeg/Opus/x264 bloat) | `IOCPKCPClient` (IOCP+KCP), `Software\NetAssist` registry config, scheduled `.bin` plugin loader, `MemoryDllRunner` (`RunSimpleTcp`), `0x66` host beacon | SysTorch, DIE, PE-bear, Ghidra | YARA + IOCs |
| [**MedusaLocker Ransomware Analysis**](./Medusa-Ransomware-Analysis/) | Ransomware (`MedusaLocker`) | Unpacked Native C++ | Single-instance GUID mutex, COM Elevation Moniker (`Elevation:Administrator!new:`), `EnableLUA = 0`, 22+ services &amp; 28 processes killed, backup wipe, RSA+AES local &amp; SMB encryption | Ghidra | YARA + IOCs |
| [**SmokeLoader (UACModuleSmokeLoader)**](./SmokeLoader-UACModule-Analysis/) | MBR/GPT Wiper (`random.exe`) | Themida / WinLicense | PE-sieve memory unpack, hashed `API_resolve`, `explorer.exe` PEB spoofing, COM Elevation Moniker, raw `\\.\PHYSICALDRIVE0` Sector 0 overwrite &amp; forced reboot | SysTorch, DIE, x64dbg, ScyllaHide, PE-sieve, Ghidra | YARA + IOCs |

---

## Guides & Teardowns

<p align="center">
  <img src="assets/section-guides.svg" alt="02 // Guides & Teardowns" width="100%" />
</p>

| Write-Up | Scope | Topics Covered | Tools |
| :--- | :--- | :--- | :--- |
| [**Your Guide Towards Anti-Debugging**](./Your-Guide-Towards-Anti-Debugging/) | Windows x86 (PMA Ch. 16 Labs 1-3) | Entropy &amp; import triage, direct `fs:[0x30]` PEB checks (`BeingDebugged`, `ForceFlags`, `NtGlobalFlag`), pre-main TLS callbacks (`FindWindowA`, `OutputDebugStringA`), `GetTickCount` timing traps, static patching | DIE, PE-bear, Ghidra, x64dbg |
| [**Mobile Game Teardown**](./MobileGamer-Teardown/) | Android ARM64 / Godot 4 | Split APK merging, Pairip anti-tamper inspection, unencrypted Godot 4 Sparse PCK (`assets.sparsepck`), plaintext JSON economy &amp; GDSC bytecode exposure, client-side security mitigations | APKEditor, Ghidra |

---

## CrackMes & Keygens

<p align="center">
  <img src="assets/section-crackmes.svg" alt="03 // CrackMes & Keygens" width="100%" />
</p>

Sorted by difficulty (hardest custom packers first).

| Write-Up | Author | Arch | Diff | Key Techniques | Tools |
| :--- | :--- | :--- | :---: | :--- | :--- |
| [**Find the Decryption Key (Custom Packer)**](./Find-the-Decryption-Key-Custom-Packer/) | [deo](https://crackmes.one/user/deo) | `x64` | `4.5` | Multi-layer custom packer dumped via `WriteFile` BP + Scylla IAT rebuild; stride-5 `rol8`/`ror8` keyspace collapse (475 checks) | x64dbg, ScyllaHide, Scylla, PE-bear, DIE, Python |
| [**Kowfsun's Custom Packed CrackMe**](./Kowfsun-Custom-Packed-Crackme/) | Kowfsun | `x64` | `4.0` | Minimal PEB ScyllaHide profile to dodge `NtQueryInformationProcess` anti-hook check, `WriteFile` BP dump at `0x401000`, 4-stage state machine inversion | x64dbg, ScyllaHide, PE-bear, Ghidra, Python |
| [**niko122's Impossible Console CrackMe**](./niko122's-impossible-console-crack-me/) | niko122 | `x64` | `3.7` | `rdtsc` timing anti-debug &amp; non-deterministic jump table, CRT startup tracing to `main`, runtime-allocated decrypted region, MSVC `std::string` SSO compare | x64dbg |
| [**SirWardrake's GrannysQuest**](./SirWardrake's-GrannysQuest/) | [SirWardrake](https://crackmes.one/user/SirWardrake) | `x64` | `3.5` | 4-day validation chain, Fibonacci keygen, dead-code hash obfuscation, assembly-level `CDQE` sign-extension, raw IEEE-754 XMM XOR &amp; `CVTTSD2SI` overflow | Ghidra, Python |
| [**SirWardrake's KeygenMe_3_SWD**](./SirWardrake's-KeygenMe_3_SWD/) | [SirWardrake](https://crackmes.one/user/SirWardrake) | `x64` | `3.3` | Base-36 serial decoding, weighted/XOR/multiplicative equations, dual-state 32-bit rotational hash mixing, full Python keygen + patch targets | Ghidra, Python |
| [**Pitou's Evasive**](./pitou's-Evaisve/) | [Pitou](https://crackmes.one/user/pitou) | `x64` | `3.0` | Packed `.rsrc` unpacking via `VirtualProtect` hooking, `call rax` OEP transfer, CRT-to-`main` trace, runtime stack XOR decryption | x64dbg |
| [**JapaCZECH's Medium CrackMe**](./JapaCZECH's-Medium-Crackme/) | [JapaCZECH](https://crackmes.one/user/JapaCZECH) | `x86` | `2.8` | Static bypass of 3-layer anti-debug (`IsDebuggerPresent`, `GetTickCount`, `self_modify`), little-endian `0xAA` XOR credential recovery + patched binary verification | Ghidra |
| [**Tut's LSDtrip**](./Tut's-LSDtrip/) | [Tut](https://crackmes.one/user/Tut) | `x86` | `2.5` | Weighted ASCII sum validation, `fgets` trailing `\n` trap (`945 - 50 = 895`), Python brute-force keygen | Ghidra, Python |
| [**admin31's cantcrack**](./cantcrack-admin31/) | [admin31](https://crackmes.one/user/admin31) | `x64` | `2.2` | Serial pattern recovery (`XXXXX-XXXX-XXX`), 3-segment multi-key XOR (`0x37`, `0x41`, `0x23`), jump patch option | Ghidra |
| [**NoOff's LoginCrackme**](./NoOff's-LoginCrackme/) | [NoOff](https://crackmes.one/user/NoOff) | `x64` | `2.1` | Stack-initialized lookup array, multi-stage XOR validation loop, static passphrase extraction | Ghidra |
| [**j2cks1337's password.exe (Nuclearhp)**](./nuclearhp-crack/) | [j2cks1337](https://crackmes.one/user/j2cks1337) | `x64` | `1.9` | Dynamic username-derived password (`sum(ASCII) * len`), Python keygen, static `JZ`/`JNZ` flip &amp; x64dbg runtime flag bypass | Ghidra, x64dbg, Python |
| [**DonCris's Existential Vending Machine**](./Existential-Vending-Machine/) | DonCris | `x64` | `1.7` | `calculate_soul_weight` reconstruction (`(sum * 13) + 7`), access code formula (`(weight ^ 0xFACE) - 0x7B`), Python keygen &amp; patch options | Ghidra, Python |
| [**whekkees's Login CrackMe**](./crackme-1/) | whekkees | `x64` | `1.6` | String recon, C++ `memcmp` buffer tracing, hardcoded credential extraction &amp; `JNZ` NOP patching | Ghidra |

---

<p align="center">
  <img src="assets/footer-ring0.svg" alt="OmarRing0 // End of Index" width="100%" />
</p>
