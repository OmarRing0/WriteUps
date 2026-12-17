# WriteUps

Collection of reverse engineering and security writeups.

## Writeups

- [Basic crackme](./crackme-1/) — Simple login/password binary (x86-64, Ghidra)
- [DonCris's Existential Vending Machine](./Existential-Vending-Machine/) — Keygen/math-based CrackMe, static analysis (x86-64, Ghidra)
- [j2cks1337 Nuclearhp](./nuclearhp-crack/) — Keygen CrackMe with static & dynamic patch bypass (x86-64, Ghidra, x64dbg)
- [admin31's cantcrack](./cantcrack-admin31/) — Serial-format keygen with multi-key XOR string decryption (x86-64, Ghidra)
- [NoOff's LoginCrackme](./NoOff's-LoginCrackme/) — Multi-stage XOR-based password validation with obfuscated lookup arrays (x86-64, Ghidra)
- [Tut's LSDtrip](./Tut's-LSDtrip/) — Weighted character sum validation with newline trap (x86, Ghidra)
- [JapaCZECH's Medium Crackme](./JapaCZECH's-Medium-Crackme/) — Triple-layer anti-debug bypass via static analysis, XOR credential decryption (x86, Ghidra)
- [SirWardrake's KeygenMe_3_SWD](./SirWardrake's-KeygenMe_3_SWD/) — Full keygen implementation with base-36 encoding, weighted math, and complex hash mixing (x86-64, Ghidra)
- [SirWardrake's Grannys Quest](./SirWardrake's-GrannysQuest/) — 4-day validation chain with Fibonacci keygen and CPU-level exploitation (CDQE, CVTTSD2SI overflow), dead code obfuscation (x86-64, Ghidra)
- [Pitou's Evaisve](./pitou's-Evaisve/) — Packed binary unpacking via VirtualProtect hooking, XOR decryption loop, CRT initialization analysis, flag extraction from obfuscated stack array (x64dbg, PE analysis)
- [niko122's Impossible Console Crack Me](./niko122's-impossible-console-crack-me/crackmeh_writeup.md) — rdtsc timing anti-debug, runtime-decrypted code region (packer, XOR, string/data encryption), anti-tamper checks, CRT startup tracing to find main, inline std::string password comparison (x64dbg, x86-64)
- [Mobile Game Teardown](./MobileGamer-Teardown/) — Android game security teardown: merging split APKs, unpacking with APKEditor, spotting Pairip anti-tamper, and finding an unencrypted Godot 4 PCK with the whole economy in plaintext JSON and readable GDScript bytecode, plus a client-side trust and mitigation breakdown (Android, Godot, Ghidra, APKEditor)
- [Your Guide Towards Anti-Debugging](./Your-Guide-Towards-Anti-Debugging/) — PEB BeingDebugged/ForceFlags/NtGlobalFlag checks, TLS callback anti-debug, GetTickCount timing traps, entropy and import recon (Ghidra, x64dbg, DIE, PE-bear)
- [Kowfsun's Custom Packed Crackme](./Kowfsun-Custom-Packed-Crackme/) — anti-debugging, packer, string/data encryption, crypto (x64dbg, ScyllaHide, PE-bear, Ghidra)
- [Find the Decryption Key - Custom Packer](./Find-the-Decryption-Key-Custom-Packer/) — packer + anti-debugging + runtime decrypt, solved by WriteFile breakpoint dump and brute force (x64dbg, Scylla, Python)
- [SmokeLoader (UACModuleSmokeLoader) analysis](./SmokeLoader-UACModule-Analysis/) — Themida unpacking via PE-sieve, UAC bypass via COM Elevation Moniker, MBR/GPT wiper analysis (DIE, x64dbg, ScyllaHide, PE-sieve, Ghidra)
- [Medusa Ransomware analysis](./Medusa-Ransomware-Analysis/) — ransomware: UAC bypass, service and process kill, backup deletion, file encryption (Ghidra)
---

*More writeups coming soon.*
