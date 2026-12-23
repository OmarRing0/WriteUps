<p align="center">
  <img src="images/header-simpleremoter.svg" alt="SimpleRemoter v1.3.9 (Gh0st RAT Lineage) Analysis" width="100%" />
</p>

# SimpleRemoter v1.3.9 (Gh0st RAT Lineage) Analysis

| Field | Value |
| :--- | :--- |
| **Family** | `SimpleRemoter` (`v1.3.9`), Gh0st RAT lineage |
| **Platform** | Windows x86-64 (PE32+) |
| **SHA-256** | `2b1f76caec5229bfe7a7ca50e28e646836e2d033e90c25a48bc4f384a3e74f1d` |
| **MD5** | `b8ae8b71b42a9c3f053f23253934ff92` |
| **ImpHash** | `07fd8fb50d842087c7f874aa9112d535` |
| **RichHash** | `6d01d144811511ee01f2f021451ca43b` |
| **Build Stamp** | `Sep 25 2026-0007` |
| **Tools** | SysTorch, Detect It Easy (DIE), PE-bear, Ghidra |

---

## Intro: The "Potato PC Optimizer"

Do you remember that one pop-up ad promising to turn your potato PC into a quantum computer? *"Tired of your slow PC? Download CPU Cleaner / Processor Optimizer!"*

And like any 12-year-old gamer, you trusted the process, downloaded it, and waited for more FPS, only for your PC to actually get **slower**. If you were an educated kid, you called it a virus. Today we find out what it was really doing.

Today we're analyzing a massive **Windows x64 RAT** (`SimpleRemoter-v1.3.9`, part of the classic **Gh0st RAT** family).

> **Note:** Analyzing a RAT is nothing like reversing a linear crackme or a wiper. Most single-purpose malware goes straight to the point. RATs love hiding inside huge C++ codebases (`main` alone is over 1,500 lines and core setup is ~5,000+ lines), mixing boring utility plumbing with real backdoor logic. We don't need to decompile every byte like a PlayStation 5 emulator; we focus on what actually matters for behavior, IOCs, and detection.

---

## Step 1: Triage (`SysTorch` vs. Detect It Easy)

First stop: my precious [**SysTorch**](https://github.com/OmarRing0/SysTorch), and even before opening Ghidra, it lit up like a Christmas tree:

* **Verdict:** `[CRITICAL] NIGHTMARE, Expert Only (9.8 / 10.0)`
* **Avg entropy:** **`3.61 / 8.00`**
* **Top MITRE-tagged signals:**
  * `[T1486]` Ransomware-style file encryption pattern
  * `[T1055]` Process injection / remote code execution
  * `[T1071]` Network command-and-control pattern

So always listen to the torch. Let it lead the way like, eh... a light. *(Very lame joke, Omar. You're right, back to reversing.)*

![SysTorch Executive Summary flagging the sample as CRITICAL NIGHTMARE 9.8/10.0](images/01-systorch-triage.png)

Next, I ran **Detect It Easy (DIE)**, which proudly flagged the binary as **`packed(90%)`** with an overall entropy of **`7.20964`**.

Before you yell *"Omar, are you seriously arguing with DIE?"*, no, I'm questioning the *method*. DIE leans heavily on **Shannon entropy** to detect packing (encrypted data looks random; repeated bytes sit near zero). Look at the actual DIE diagram:

* `Header` (`0x0`, size `0x400`): entropy **`3.92097`** (`not packed`)
* `.text` (`0x1000`, size `0x467000` / ~4.6 MB): entropy **`6.66516`** *(totally normal for a large MSVC C++ binary)*
* **`~6 MB` to `~22 MB`:** flat **`0.0`** (zero padding)
* **`~24 MB` to `~105 MB`:** flat **`8.0`** (huge high-entropy trailing blob/overlay, *that's* what fooled DIE into screaming `packed(90%)`)

![DIE Entropy Diagram showing .text at 6.66516, a flat 0.0 gap, and a massive flat 8.0 trailing region](images/02-die-entropy-diagram.png)

Cross-checking in **PE-bear** confirms normal section headers and matching sizes (just standard `.text`, `.rdata`, `.data`, `.pdata`, `_RDATA`, `.rsrc`, `.reloc`, no custom packer section at all).

Checking the `.rdata` strings explains **why** this binary is so ridiculously huge: the author statically linked entire multimedia libraries straight into the RAT client:

| Address | Library / Path Leak | Likely RAT Purpose |
| :--- | :--- | :--- |
| `0x14046e440` | `JsonCpp` (`Json::Value::*`) | Config / message serialization |
| `0x14046f860` | `C:\github\opus-1.6.1\` | Live audio / microphone compression |
| `0x140490f68` | `C:\github\ffmpeg-7.1\` (`libavcodec`, H.264, AAC, D3D11VA/D3D12VA/DXVA2) | Screen / webcam streaming |
| `0x1404c55a0` / `0x1404cfc80` | `x264` + full embedded OpenCL kernels | Video encoding for remote desktop |

So most of the binary isn't even malicious logic; it's FFmpeg, x264, and Opus bloated straight into the exe. The actual SimpleRemoter-specific strings start further down around `0x140514000+`.

Verdict: **the executable code itself isn't packed.** It's just a bloated C++ build sitting next to a giant high-entropy trailing region. Still, knowing the family name isn't the whole job. Open-source RATs get customized constantly, so we map the real internals to build reliable detection rules and understand what this build actually does.

---

## Step 2: Initialization, Persistence & Registry Config

The early setup has a lot of C++ boilerplate, plus several telling artifacts:

### 1. Executable Path Hashing (`FNV-1a` 64-bit)

The binary grabs its own path with `GetModuleFileNameA`, lowercases it via `CharLowerA`, and hashes it using standard **64-bit FNV-1a** (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`). Because it only depends on the file path, it's completely deterministic, used as a local instance/config key identifier.

```c
GetModuleFileNameA(NULL, path, 0x104);
CharLowerA(path);
uint64_t hash = 0xcbf29ce484222325ULL;
for (BYTE* p = path; *p != 0; p++) {
    hash = (hash ^ *p) * 0x100000001b3ULL;
}
```

![64-bit FNV-1a hash loop over lowercased GetModuleFileNameA path](images/03-fnv1a-hash-loop.png)

![Caller storing the computed FNV-1a path hash](images/04-path-hash-call.png)

### 2. Activity / Idle Check (`GetLastInputInfo`)

This function grabs `GetLastInputInfo` and compares it to `GetTickCount64()`. If the user has interacted within the last **`300000` ms (5 minutes)**, it calls `GetForegroundWindow()` and `GetActiveWindowTitle()`.

```c
GetLastInputInfo(&lii);
if ((int)GetTickCount64() - lii.dwTime < 300000) {
    hwnd = GetForegroundWindow();
    GetActiveWindowTitle();
}
```

At first glance it looks like an anti-sandbox check, **but** there's no exit/kill branch here. It only grabs the active window when the user *is* active, so it's more likely active-window / user-activity telemetry than a hard sandbox evasion kill switch.

![GetLastInputInfo and GetTickCount64 5-minute check calling GetForegroundWindow and GetActiveWindowTitle](images/05-idle-window-check.png)

### 3. Privileges & Scheduled Task Persistence

The binary checks its privilege level repeatedly and uses the **Windows COM Task Scheduler** to register itself as a repeating task. (Yes, Discord and WhatsApp schedule tasks too. By itself it's just persistence; paired with everything below, it's clearly a RAT.)

### 4. Registry Configuration (`Software\NetAssist`)

All runtime configuration lives under **`Software\NetAssist`** (initialized via `SettingConfig`), accessed through helper `ReadRegString` (`CreateOrGetKey` + `RegQueryValueExA`) under a `settings` subkey:

| Key (`settings\*`) | Purpose |
| :--- | :--- |
| `master` | C2 master host / configuration |
| `valid_to` | Build / license expiration value |
| `share_list` | Shared host/list configuration |
| `Password` / `PwdHmac` | Auth password & HMAC verification |
| `group_name` | Victim grouping label (appended to hostname) |
| `install_time` | First-run timestamp (stored in **UTC+8**) |
| `location`, `public_ip`, `ip_time` | Cached geolocation & IP (refreshed every 7 days) |
| `client_id` | Persistent victim fingerprint |
| `<plugin>.bin` / `.lastrun` / `.count` | Scheduled plugin payloads & run state |

![Reading settings\master from registry](images/07-reg-master.png)

![Reading settings\valid_to from registry](images/08-reg-valid-to.png)

![Reading settings\share_list from registry](images/09-reg-share-list.png)

![Reading settings\PwdHmac via vftable call](images/10-reg-pwdhmac.png)

![Reading settings\Password via vftable call](images/11-reg-password.png)

![Reading settings value DAT_1405161e0 via vftable call](images/12-reg-dat-setting.png)

### 5. Networking, Threading & Synchronization

* Hostname resolution uses standard `inet_pton` → `gethostbyname` → `inet_ntoa`.
* Worker threads are spun up with `CreateThread` (`FUN_1400fe0ac`).
* The network transport object uses **`IOCPKCPClient::vftable`** (**KCP over UDP** alongside IOCP, not just plain TCP).
* Registers a named sync event formatted as **`"SERVICE [%d] FINISH RUNNING"`** (with the current PID), guarded by a critical section, then hands off to the plugin loader (`FUN_1400e11d4`).

![DNS resolution via inet_pton, gethostbyname, and inet_ntoa](images/13-dns-resolution.png)

![Worker thread launch via CreateThread into FUN_1400fe0ac](images/14-createthread-plugin.png)

![IOCPKCPClient vftable setup, SERVICE [%d] FINISH RUNNING event, and call to FUN_1400e11d4](images/15-iocpkcpclient-event.png)

---

## Step 3: `CKernelManager`, `AuthKernelManager` & `.bin` Plugin Loader

Once we spot **`CKernelManager::vftable`** and **`AuthKernelManager::vftable`** (classic Gh0st/SimpleRemoter C++ OOP), we're in the real RAT core:

* **`FUN_1400dd458` (`CKernelManager` constructor):** Initializes the `vftable`, a `SettingConfig` object, string/map fields, client ID, and a **1,024-entry (`0x400`)** worker/task slot table.
* **`AuthKernelManager`:** Wraps `FUN_1400dd458`, swaps in `AuthKernelManager::vftable`, and attaches a `SettingConfig` rooted at **`Software\NetAssist`**.

![CKernelManager::vftable constructor initializing 0x400 task slots](images/16-ckernelmanager-ctor.png)

![AuthKernelManager::vftable setup rooted at Software\NetAssist](images/17-authkernelmanager-netassist.png)

* **`FUN_1400e11d4` (Scheduled Plugin Loader):** Slowed Ghidra right down when opening it. Always a good sign you're in the right function.
  * Reads configured plugins from `settings`, strips the last 4 characters of each name, and appends **`.bin`**.
  * Validates payload size (`>= 0x65` bytes) and checks `.lastrun` / `.count` against a schedule mode:

    | Mode | Schedule Rule |
    | :--- | :--- |
    | `0` or `6` | Disabled / manual only |
    | `1` (Interval) | Run when `(now - lastrun) / 10,000,000 >= interval_seconds` (`FILETIME` 100ns ticks) |
    | `2` (Daily) | Once per calendar day after configured minute-of-day |
    | `3` (Weekly) | Once per week on matching `dayOfWeek` |
    | `4` (Monthly) | Once per month on matching `dayOfMonth` |
    | `5` (Yearly) | Once per year on matching `month` & `day` |

  * **XOR Stack-String Decryption (`(i % 55) + 55`):**
    Decoding the two stack buffers via magic multiply `0x29e4129f` (`byte ^ ((i % 55) + 55)`) gives us:
    * `local_5a0` → **`ExecuteDLLProc`**
    * `local_258` → **`E:\SimpleRemoter-v1.3.9\client\KernelManager.cpp`** *(exact leaked source path + version)*

  * Launches **`FUN_1400ddec0` (`ExecuteDLLProc`)** on a new thread.

---

## Step 4: In-Memory Plugin Execution (`FUN_1400ddec0` / `ExecuteDLLProc`)

`ExecuteDLLProc` handles two execution modes based on header field `local_658`:

### Mode 0: Remote Process Injection (Stubbed Out in This Build)

* Reads target PID from `uStack_60b` (`< 0` uses `GetCurrentProcessId()`, `0` calls `FUN_1400dce04`).
* `FUN_1400dce04` looks for an existing **`conhost.exe`** via `CreateToolhelp32Snapshot`, or spawns a hidden one (`SW_HIDE`) via `CreateProcessA`, then checks process bitness via `FUN_1400dd078` (`IsWow64Process2` with fallback to `IsWow64Process`).
* **Twist:** There is **no `VirtualAllocEx`, `WriteProcessMemory`, or `CreateRemoteThread`** in `FUN_1400dce04`. Injection appears stripped/disabled in this build, so it simply closes handles and returns `0`.
* Logs status back to C2 with packet ID **`0xf1`**: `"Inject %s to process [%d] %s"`.

### Mode 1: Reflective In-Memory DLL Loading (`MemoryDllRunner`)

Loads the raw `.bin` DLL straight from RAM via **`MemoryDllRunner::vftable`** (`FUN_1400ddce4`) and dispatches an export based on `uStack_650`:

| `uStack_650` | Export Resolved | Behavior |
| :---: | :--- | :--- |
| `0` | *(none / `DllMain`)* | Loads DLL and loops `Sleep(1000)` until stopped |
| `1` | `DAT_140516fe8` | Calls export with the `0x78`-byte C2 config block |
| `2` | `RunSimpleTcp` | Reverse proxy / TCP tunneling plugin (stays resident in RAM) |
| `3` | `RunSimpleTcpWithToken` | Same as mode 2, with auth token (stays resident in RAM) |

On quick failure (within ~15 seconds), modes `2` and `3` log `"Run %s [proxy %d] failed: %d"` back over C2 (packet ID `0xf1`). On exit, `ExecuteDLLProc` frees its buffers and returns the date-stamped magic code **`0x20250529`** (`2025-05-29`).

---

## Step 5: The `0x66` Login / Beacon Packet (`FUN_1400f6f50` / `BuildLoginPacket`)

Right after connecting, the RAT builds a `0x410`-byte system-fingerprint beacon starting with Gh0st/SimpleRemoter token **`0x66`**:

* **Build stamp:** Hardcoded `"Sep 25 2026"` formatted as **`"Sep 25 2026-0007"`**.
* **System specs:** CPU speed (`HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` → `~MHz`), OS version, architecture & core count (`GetNativeSystemInfo` / `GetSystemInfo`), total RAM in GB (`GlobalMemoryStatusEx`), monitor count & resolution (`EnumDisplayMonitors` / `GetSystemMetrics` as `"%d:%d*%d"`).
* **Identity:** Hostname + optional `group_name` (`"hostname/group_name"`), username (`GetUserNameW`), SID, PID, executable path & formatted file size (`KB`/`MB`).
* **Timestamps:** Process start time (`GetProcessTimes`) plus persistent `install_time` explicitly shifted to **UTC+8** (`tm_hour + 8`, China Standard Time).
* **IP & Geo (`IPConverter::vftable`):** Caches `public_ip`, `location`, and `ip_time` under `settings` and refreshes every **7 days** (`0x93a80` = 604,800s).
* **Persistent `client_id`:** Hashes `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` + lowercased exe path (`GetLongPathNameA`); falls back to hashing `(public_ip, hostname, OS, CPU_MHz, exe_path)` if `MachineGuid` fails.
* **XOR Stack-String Decryption (`(i % 57) + 56`):**
  Magic multiply `0x1f7047dd` (`byte ^ ((i % 57) + 56)`) decodes:
  * `local_1780` → `"Hello, World!"` *(default placeholder check)*
  * `local_1308` → `"Happy New Year!"` *(default placeholder check)*
  * `local_1208` → `61f04dd637a74ee34493fc1025de2c131020536da751c29e3ff4e9024d8eec43` *(64-char default hex hash/token)*

---

## Indicators of Compromise (IOCs)

| Type | Indicator |
| :--- | :--- |
| **SHA-256** | `2b1f76caec5229bfe7a7ca50e28e646836e2d033e90c25a48bc4f384a3e74f1d` |
| **MD5** | `b8ae8b71b42a9c3f053f23253934ff92` |
| **ImpHash** | `07fd8fb50d842087c7f874aa9112d535` |
| **RichHash** | `6d01d144811511ee01f2f021451ca43b` |
| **Registry Root** | `Software\NetAssist` (`settings` values: `master`, `valid_to`, `share_list`, `Password`, `PwdHmac`, `group_name`, `install_time`, `location`, `public_ip`, `ip_time`, `client_id`) |
| **Named Event** | `SERVICE [%d] FINISH RUNNING` |
| **Source Path Leak** | `E:\SimpleRemoter-v1.3.9\client\KernelManager.cpp` |
| **Build Stamp** | `Sep 25 2026-0007` |
| **Plugin Exports** | `RunSimpleTcp`, `RunSimpleTcpWithToken` |
| **Exit Code Marker** | `0x20250529` |
| **C2 Packet Tokens** | `0x66` (Login Beacon), `0xf1` (Inject / Run Log) |
| **Transport Class** | `IOCPKCPClient` (IOCP + KCP) |

---

## YARA Rule

```yara
rule SimpleRemoter_v1_3_9_Gh0st_RAT_Static
{
    meta:
        author = "Omar Salah (OmarRing0)"
        description = "Detects SimpleRemoter v1.3.9 (Gh0st RAT lineage) client strings and plugin loader artifacts"
        family = "SimpleRemoter / Gh0st RAT"
        date = "2026-12-24"
        sha256 = "2b1f76caec5229bfe7a7ca50e28e646836e2d033e90c25a48bc4f384a3e74f1d"

    strings:
        $reg_root  = "Software\\NetAssist" ascii wide
        $evt_fmt   = "SERVICE [%d] FINISH RUNNING" ascii
        $tcp1      = "RunSimpleTcp" ascii
        $tcp2      = "RunSimpleTcpWithToken" ascii
        $log_inj   = "Inject %s to process [%d] %s" ascii
        $log_run   = "Run %s [proxy %d] failed: %d" ascii
        $b_stamp   = "Sep 25 2026" ascii
        $pwd_hmac  = "PwdHmac" ascii
        $exit_mag  = { 29 05 25 20 } // 0x20250529 LE

    condition:
        uint16(0) == 0x5A4D and
        (
            ($reg_root and $evt_fmt and 2 of ($tcp1, $tcp2, $log_inj, $log_run, $pwd_hmac))
            or (4 of ($tcp1, $tcp2, $log_inj, $log_run, $b_stamp, $pwd_hmac, $exit_mag))
        )
}
```

---

## Final Thoughts

Turns out our "processor optimizer" was really a **process annihilator**, and a textbook `SimpleRemoter-v1.3.9` client shipping KCP transport, in-memory plugin loading, scheduled `.bin` payloads, and full host fingerprinting back to a C2.

**What's left for Part 2:** `CKernelManager::OnReceive` / `AuthKernelManager::OnReceive` (the live C2 command dispatcher), inspecting that huge trailing `8.0`-entropy region past `24 MB`, and a dynamic lab capture of the `0x66` beacon.

See you next time, Omar ;)
