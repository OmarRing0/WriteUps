<p align="center">
  <img src="images/header-antidebug.svg" alt="Your Guide Towards Anti-Debugging" width="100%" />
</p>

# Your Guide Towards Anti-Debugging

**How Binaries Know You're Watching (And How to Shut Them Up)**

| Field | Value |
| :--- | :--- |
| **Source Labs** | *Practical Malware Analysis* (Chapter 16: `Lab16-01`, `Lab16-02`, `Lab16-03`) |
| **Platform** | Windows (x86) |
| **Techniques** | Direct PEB reads (`fs:[0x30]`), TLS callbacks (`FindWindowA`, `OutputDebugStringA`), `GetTickCount` timing traps, static patching |
| **Tools** | Detect It Easy (DIE), PE-bear, Ghidra, x64dbg |

**Contents:** [Step 0: Recon Routine](#step-0-the-recon-routine-die--pe-bear) · [Lab 1: Direct PEB Checks](#lab-1-direct-peb-checks--self-deletion-lab16-01exe) · [Lab 2: TLS Callbacks](#lab-2-pre-main-execution--silent-sabotage-lab16-02exe) · [Lab 3: Timing Traps](#lab-3-timing-traps--intentional-crashes-lab16-03exe) · [Omar's Quick Rules](#omars-quick-rules-for-anti-debugging)

---

Ever been so excited to reverse a binary until life decides, "No, no—that's gonna wait for a bit"?

In other words: have you ever dealt with anti-debuggers?

Before you start regretting life and reading a term that sounds straight out of Area 51, what even is anti-debugging? As a curious reverse engineer, you just can't help digging into stuff with x64dbg or whatever debugger you have sitting on your desktop. Sorry to break the fun for you, but life is never that simple. Something always has to mess it up. (Wait—Omar, aren't we technically the villains in this story? Shhhhhhh.)

Anti-debuggers are your true nemesis. Their only purpose in life is to make your digging miserable—either by crashing the program, deleting the file off your disk, or quietly feeding you fake data the second they realize someone is single-stepping through their assembly.

Not for long, though. Omar himself is here to walk you through how to spot, trace, and neutralize them.

Today we're using the three labs from Chapter 16 of *Practical Malware Analysis* (PMA) as our playground. Because the book is from 2011, some references inside the binaries look hilarious today—like checks for `OLLYDBG`. Imagine having to use an app called "Oily" back in the day. Sucks to be a 2011 reverse engineer.

---

## Step 0: The Recon Routine (DIE & PE-bear)

Before we even touch a disassembler, your first step is always throwing the `.exe` into Detect It Easy (DIE) to check the compiler/language, spot common packers, and inspect entropy.

**What's entropy?**

Entropy simply measures the randomness of the bytes inside a file:

- In normal English, even though we have 26 letters, our entropy is low because our speech isn't random—we repeat common letters and patterns constantly. (For more on this, go read about cryptography, you ungrateful reverse engineers.)
- In a binary, low entropy means repeating, predictable byte patterns—normal compiled code.
- High entropy means pure chaos, like someone smashing `1@ax$tgh` on a keyboard—which usually screams encryption or compression.

As a rule of thumb, anything below 6 is normal, while anything creeping toward 7–8 usually means packed or encrypted data (though exceptions exist, like embedded media or compressed resources).

Once DIE gives us the green light, we open PE-bear for two quick sanity checks:

- **Imports:** If an `.exe` only imports five functions—mostly `VirtualProtect`, `VirtualAlloc`, and `LoadLibrary`—it's almost certainly packed. On the flip side, if the imports look normal, we scan them immediately for snitch APIs like `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `GetTickCount`, or `OutputDebugStringA`.
- **Section headers (Raw Size vs. Virtual Size):** If you're a good student of mine, you already remember why—if you don't, I'll let it slide this time. A tiny Raw Size on disk paired with a massive Virtual Size in memory means the binary is unpacking itself at runtime.

---

## Lab 1: Direct PEB Checks & Self-Deletion (`Lab16-01.exe`)

### Recon

In DIE, we see it's compiled with C++, so we can safely bring out our beloved flying dragon: Ghidra. Entropy in `.text` is slightly elevated, while the rest of the sections look calm.

![PE-bear entropy view of Lab16-01.exe, with .text slightly elevated](images/01-lab1-entropy.jpg)

![PE-bear entropy regions for the .rdata and .data sections of Lab16-01.exe](images/02-lab1-entropy-rdata-data.jpg)

Moving to PE-bear: normal imports, normal section sizes, and zero obvious anti-debugging API calls.

![PE-bear import table of Lab16-01.exe](images/03-lab1-imports.jpg)

![PE-bear disassembly of the entry point in .text](images/04-lab1-entry-disasm.jpg)

Oh yeah, maybe life is starting to smile for us. Time to load it into Ghidra.

![Ghidra CodeBrowser showing the decompiled entry function of Lab16-01.exe](images/05-lab1-entry-ghidra.jpg)

### Hunting Down `fs:[0x30]`

Since our first line of attack (checking imported anti-debug APIs) came up clean, we move straight to the second method: searching the disassembly for `fs:[` (32-bit) or `gs:[` (64-bit).

Why? Oh rookie, time to explain.

In Windows, every running process gets its own private data structure in user-mode memory called the PEB (Process Environment Block). Windows uses it to keep track of everything about the process—loaded DLLs, command-line arguments, heap settings, and, conveniently for malware authors, whether a debugger is attached. On 32-bit Windows, the FS segment register points to the Thread Environment Block (TEB), and `fs:[0x30]` points straight to the PEB (on 64-bit, it's `gs:[0x60]`). Malware authors love reading the PEB directly in assembly so they don't have to import `IsDebuggerPresent` and give themselves away in the import table.

Sure enough, searching for `fs:[0x30]` in Ghidra hits paydirt immediately:

![Ghidra text search for fs:[ in Lab16-01.exe returning 86 entries](images/06-lab1-fs-search.jpg)

```asm
00403554  64 a1 30 00 00 00    MOV   EAX, FS:[0x30] => ProcessEnvironmentBlock
0040355a  8a 58 02             MOV   BL, byte ptr [EAX + 0x2]
```

And tadaaaaaaa—it reads `PEB + 0x2` (the `BeingDebugged` byte) and checks if it's non-zero. Ghidra's decompiler makes it even cleaner:

```c
FUN_00403970();
if (*(char *)((int)ProcessEnvironmentBlock + 2) != '\0') {
  FUN_00401000();
}
```

![Ghidra listing and decompiler view of FUN_00403530 showing the PEB checks](images/07-lab1-peb-checks.jpg)

Let's inspect `FUN_00401000()` to see what happens when it catches us. (Spoiler: Ghidra lied, this function isn't fun at all.)

<details>
<summary>Full decompile of <code>FUN_00401000</code> (unedited)</summary>

```c
void FUN_00401000(void)
{
  char cVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  char *pcVar5;
  char *pcVar6;
  char *pcVar7;
  CHAR local_20c [260];
  char local_108 [260];

  GetModuleFileNameA((HMODULE)0x0,local_20c,0x104);
  GetShortPathNameA(local_20c,local_20c,0x104);
  uVar2 = 0xffffffff;
  pcVar5 = s_/c_del_0040c040;
  do {
    pcVar7 = pcVar5;
    if (uVar2 == 0) break;
    uVar2 = uVar2 - 1;
    pcVar7 = pcVar5 + 1;
    cVar1 = *pcVar5;
    pcVar5 = pcVar7;
  } while (cVar1 != '\0');
  uVar2 = ~uVar2;
  pcVar5 = pcVar7 + -uVar2;
  pcVar7 = local_108;
  for (uVar3 = uVar2 >> 2; uVar3 != 0; uVar3 = uVar3 - 1) {
    *(undefined4 *)pcVar7 = *(undefined4 *)pcVar5;
    pcVar5 = pcVar5 + 4;
    pcVar7 = pcVar7 + 4;
  }
  for (uVar2 = uVar2 & 3; uVar2 != 0; uVar2 = uVar2 - 1) {
    *pcVar7 = *pcVar5;
    pcVar5 = pcVar5 + 1;
    pcVar7 = pcVar7 + 1;
  }
  uVar2 = 0xffffffff;
  pcVar5 = local_20c;
  do {
    pcVar7 = pcVar5;
    if (uVar2 == 0) break;
    uVar2 = uVar2 - 1;
    pcVar7 = pcVar5 + 1;
    cVar1 = *pcVar5;
    pcVar5 = pcVar7;
  } while (cVar1 != '\0');
  uVar2 = ~uVar2;
  iVar4 = -1;
  pcVar5 = local_108;
  do {
    pcVar6 = pcVar5;
    if (iVar4 == 0) break;
    iVar4 = iVar4 + -1;
    pcVar6 = pcVar5 + 1;
    cVar1 = *pcVar5;
    pcVar5 = pcVar6;
  } while (cVar1 != '\0');
  pcVar5 = pcVar7 + -uVar2;
  pcVar7 = pcVar6 + -1;
  for (uVar3 = uVar2 >> 2; uVar3 != 0; uVar3 = uVar3 - 1) {
    *(undefined4 *)pcVar7 = *(undefined4 *)pcVar5;
    pcVar5 = pcVar5 + 4;
    pcVar7 = pcVar7 + 4;
  }
  for (uVar2 = uVar2 & 3; uVar2 != 0; uVar2 = uVar2 - 1) {
    *pcVar7 = *pcVar5;
    pcVar5 = pcVar5 + 1;
    pcVar7 = pcVar7 + 1;
  }
  uVar2 = 0xffffffff;
  pcVar5 = &DAT_0040c038;
  do {
    pcVar7 = pcVar5;
    if (uVar2 == 0) break;
    uVar2 = uVar2 - 1;
    pcVar7 = pcVar5 + 1;
    cVar1 = *pcVar5;
    pcVar5 = pcVar7;
  } while (cVar1 != '\0');
  uVar2 = ~uVar2;
  iVar4 = -1;
  pcVar5 = local_108;
  do {
    pcVar6 = pcVar5;
    if (iVar4 == 0) break;
    iVar4 = iVar4 + -1;
    pcVar6 = pcVar5 + 1;
    cVar1 = *pcVar5;
    pcVar5 = pcVar6;
  } while (cVar1 != '\0');
  pcVar5 = pcVar7 + -uVar2;
  pcVar7 = pcVar6 + -1;
  for (uVar3 = uVar2 >> 2; uVar3 != 0; uVar3 = uVar3 - 1) {
    *(undefined4 *)pcVar7 = *(undefined4 *)pcVar5;
    pcVar5 = pcVar5 + 4;
    pcVar7 = pcVar7 + 4;
  }
  for (uVar2 = uVar2 & 3; uVar2 != 0; uVar2 = uVar2 - 1) {
    *pcVar7 = *pcVar5;
    pcVar5 = pcVar5 + 1;
    pcVar7 = pcVar7 + 1;
  }
  ShellExecuteA((HWND)0x0,(LPCSTR)0x0,s_cmd.exe_0040c030,local_108,(LPCSTR)0x0,0);
  FUN_00403864(0);
  return;
}
```

</details>

Short summary: it grabs its own file path, passes `/c del <path>` to `cmd.exe` via `ShellExecuteA`, and exits—literally deleting itself off your hard drive the second it spots a debugger. Classic `debuggerdetected()` behavior.

### Naming & Patching

Once we rename `FUN_00401000` to `debuggerdetected()`, the rest of main lights up like a Christmas tree—it isn't just checking one PEB field, it's checking three of them back-to-back, plus validating command-line arguments:

```c
FUN_00403970();
// 1. PEB->BeingDebugged (offset 0x02) != 0
if (*(char *)((int)ProcessEnvironmentBlock + 2) != '\0') {
  debuggerdetected();
}
// 2. PEB->ProcessHeap->ForceFlags (PEB+0x18 -> +0x10) != 0
if (*(int *)(*(int *)((int)ProcessEnvironmentBlock + 0x18) + 0x10) != 0) {
  debuggerdetected();
}
// 3. PEB->NtGlobalFlag (offset 0x68) == 0x70 (heap debug flags enabled)
if (*(int *)((int)ProcessEnvironmentBlock + 0x68) == 0x70) {
  debuggerdetected();
}
if (param_1 == 1) {
  iVar2 = FUN_00401100();
  if (iVar2 == 0) {
    debuggerdetected();
  }
  else {
    FUN_00402c40();
  }
}
...
```

<details>
<summary>Full main function after renaming <code>FUN_00401000</code> to <code>debuggerdetected()</code> (unedited)</summary>

```c
  FUN_00403970();
  if (*(char *)((int)ProcessEnvironmentBlock + 2) != '\0') {
    debuggerdetected();
  }
  if (*(int *)(*(int *)((int)ProcessEnvironmentBlock + 0x18) + 0x10) != 0) {
    debuggerdetected();
  }
  if (*(int *)((int)ProcessEnvironmentBlock + 0x68) == 0x70) {
    debuggerdetected();
  }
  if (param_1 == 1) {
    iVar2 = FUN_00401100();
    if (iVar2 == 0) {
      debuggerdetected();
    }
    else {
      FUN_00402c40();
    }
  }
  else {
    iVar2 = FUN_00402d70(*(char **)(param_2 + -4 + param_1 * 4));
    if (iVar2 == 0) {
      debuggerdetected();
    }
    iVar2 = FUN_004042cf(*(byte **)(param_2 + 4),&DAT_0040c170);
    if (iVar2 == 0) {
      if (param_1 == 3) {
        bVar1 = FUN_00402e70(local_408);
        if (CONCAT31(extraout_var,bVar1) != 0) {
          return 0xffffffff;
        }
        FUN_00402f40((LPCSTR)local_408);
      }
      else if (param_1 == 4) {
        local_40c = *(LPCSTR *)(param_2 + 8);
        FUN_00402f40(local_40c);
      }
      else {
        debuggerdetected();
      }
    }
    else {
      iVar2 = FUN_004042cf(*(byte **)(param_2 + 4),&DAT_0040c16c);
      if (iVar2 == 0) {
        if (param_1 == 3) {
          bVar1 = FUN_00402e70(local_80c);
          if (CONCAT31(extraout_var_00,bVar1) != 0) {
            return 0xffffffff;
          }
          FUN_004032c0((LPCSTR)local_80c);
        }
        else if (param_1 == 4) {
          local_810 = *(LPCSTR *)(param_2 + 8);
          FUN_004032c0(local_810);
        }
        else {
          debuggerdetected();
        }
      }
      else {
        iVar2 = FUN_004042cf(*(byte **)(param_2 + 4),&DAT_0040c168);
        if (iVar2 == 0) {
          if (param_1 == 7) {
            local_81c = *(char **)(param_2 + 8);
            local_818 = *(char **)(param_2 + 0xc);
            local_820 = *(char **)(param_2 + 0x10);
            local_814 = *(char **)(param_2 + 0x14);
            FUN_004011d0(local_81c,local_818,local_820,local_814);
          }
          else {
            debuggerdetected();
          }
        }
        else {
          iVar2 = FUN_004042cf(*(byte **)(param_2 + 4),&DAT_0040c164);
          if (iVar2 == 0) {
            if (param_1 == 3) {
              uStackY_34 = 0x4037f0;
              iVar2 = FUN_004014b0(local_1420,0x400,local_1020,0x400,local_1820,0x400,local_c20);
              if (iVar2 == 0) {
                FUN_00403939((byte *)s_k:%s_h:%s_p:%s_per:%s_0040c14c);
              }
            }
            else {
              debuggerdetected();
            }
          }
          else {
            debuggerdetected();
          }
        }
      }
    }
  }
  return 0;
}
```

</details>

The picture is completely clear now. Since our objective today is neutralizing the anti-debuggers so we can analyze the payload freely, we simply NOP out those conditional jumps (or the `CALL debuggerdetected()` instructions) in assembly.

After patching in Ghidra, the decompilation turns clean and harmless:

```c
undefined4 FUN_00403530(int param_1, int param_2)
{
  ...
  FUN_00403970();
  if (param_1 == 1) {
    FUN_00401100();
    FUN_00402c40();
  }
  else {
    ...
    // All PEB checks and debuggerdetected() branches stripped out
  }
  return 0;
}
```

<details>
<summary>Full patched decompile of <code>FUN_00403530</code> (unedited)</summary>

```c
undefined4 FUN_00403530(int param_1,int param_2)
{
  int iVar1;
  undefined1 local_1820 [1024];
  undefined1 local_1420 [1024];
  undefined1 local_1020 [1024];
  undefined1 local_c20 [1024];
  undefined4 local_820;
  undefined4 local_81c;
  undefined4 local_818;
  undefined4 local_814;
  undefined4 local_810;
  undefined1 local_80c [1024];
  undefined4 local_40c;
  undefined1 local_408 [980];
  undefined4 uStack_34;
  undefined1 *puStack_30;
  undefined4 uStack_2c;
  undefined1 *puStack_28;
  char *pcStack_24;
  undefined1 *puStack_20;
  undefined1 *puStack_1c;
  undefined1 *puStack_18;
  undefined *puStack_14;

  FUN_00403970();
  if (param_1 == 1) {
    puStack_14 = (undefined *)0x4035c0;
    FUN_00401100();
    puStack_14 = (undefined *)0x4035c9;
    FUN_00402c40();
  }
  else {
    puStack_14 = *(undefined **)(param_2 + -4 + param_1 * 4);
    puStack_18 = (undefined1 *)0x4035eb;
    FUN_00402d70();
    puStack_18 = *(undefined1 **)(param_2 + 4);
    puStack_14 = &DAT_0040c170;
    puStack_1c = (undefined1 *)0x403614;
    iVar1 = FUN_004042cf();
    if (iVar1 == 0) {
      if (param_1 == 3) {
        puStack_14 = (undefined *)0x400;
        puStack_18 = local_408;
        puStack_1c = (undefined1 *)0x403632;
        iVar1 = FUN_00402e70();
        if (iVar1 != 0) {
          return 0xffffffff;
        }
        puStack_14 = local_408;
        puStack_18 = (undefined1 *)0x40364d;
        FUN_00402f40();
      }
      else {
        local_40c = *(undefined4 *)(param_2 + 8);
        puStack_18 = (undefined1 *)0x403670;
        puStack_14 = (undefined *)local_40c;
        FUN_00402f40();
      }
    }
    else {
      puStack_18 = *(undefined1 **)(param_2 + 4);
      puStack_14 = &DAT_0040c16c;
      puStack_1c = (undefined1 *)0x40369c;
      iVar1 = FUN_004042cf();
      if (iVar1 == 0) {
        if (param_1 == 3) {
          puStack_14 = (undefined *)0x400;
          puStack_18 = local_80c;
          puStack_1c = (undefined1 *)0x4036ba;
          iVar1 = FUN_00402e70();
          if (iVar1 != 0) {
            return 0xffffffff;
          }
          puStack_14 = local_80c;
          puStack_18 = (undefined1 *)0x4036d5;
          FUN_004032c0();
        }
        else {
          local_810 = *(undefined4 *)(param_2 + 8);
          puStack_18 = (undefined1 *)0x4036f8;
          puStack_14 = (undefined *)local_810;
          FUN_004032c0();
        }
      }
      else {
        puStack_18 = *(undefined1 **)(param_2 + 4);
        puStack_14 = &DAT_0040c168;
        puStack_1c = (undefined1 *)0x403724;
        iVar1 = FUN_004042cf();
        if (iVar1 == 0) {
          local_81c = *(undefined4 *)(param_2 + 8);
          local_818 = *(undefined4 *)(param_2 + 0xc);
          local_820 = *(undefined4 *)(param_2 + 0x10);
          local_814 = *(undefined4 *)(param_2 + 0x14);
          pcStack_24 = (char *)0x403782;
          puStack_20 = (undefined1 *)local_81c;
          puStack_1c = (undefined1 *)local_818;
          puStack_18 = (undefined1 *)local_820;
          puStack_14 = (undefined *)local_814;
          FUN_004011d0();
        }
        else {
          puStack_18 = *(undefined1 **)(param_2 + 4);
          puStack_14 = &DAT_0040c164;
          puStack_1c = (undefined1 *)0x4037ae;
          FUN_004042cf();
          puStack_14 = (undefined *)0x400;
          puStack_18 = local_c20;
          puStack_1c = (undefined1 *)0x400;
          puStack_20 = local_1820;
          pcStack_24 = (char *)0x400;
          puStack_28 = local_1020;
          uStack_2c = 0x400;
          puStack_30 = local_1420;
          uStack_34 = 0x4037f0;
          iVar1 = FUN_004014b0();
          if (iVar1 == 0) {
            puStack_14 = local_c20;
            puStack_18 = local_1820;
            puStack_1c = local_1020;
            puStack_20 = local_1420;
            pcStack_24 = s_k:%s_h:%s_p:%s_per:%s_0040c14c;
            puStack_28 = (undefined1 *)0x40381d;
            FUN_00403939();
          }
        }
      }
    }
  }
  return 0;
}
```

</details>

---

## Lab 2: Pre-main Execution & Silent Sabotage (`Lab16-02.exe`)

### Recon

Same routine in DIE, with even lower entropy than Lab 1—we're good. Time for PE-bear.

![Detect It Easy scan of Lab16-02.exe](images/08-lab2-die.jpg)

![PE-bear entropy view of Lab16-02.exe, with a .tls section at the start](images/09-lab2-entropy.jpg)

No suspicious imports, no weird section sizes—so no packers.

![PE-bear import table of Lab16-02.exe](images/10-lab2-imports.jpg)

![PE-bear section headers of Lab16-02.exe showing .tls, .text, .rdata and .data](images/11-lab2-section-headers.jpg)

However, PE-bear flags a TLS callback and hands us its exact address.

![PE-bear TLS tab showing one callback at 401060](images/12-lab2-tls-callback-pe-bear.jpg)

What's a TLS (Thread Local Storage) callback? Think of it as a VIP backdoor that lets the program run code before you ever hit the entry point or `main()` breakpoint in your debugger. By the time x64dbg pauses at main and lets you look around, the TLS callback has already executed, checked for your debugger, and either killed the process or altered variables in memory. Absolute gold mine for anti-debugging.

Let's jump straight to that callback address in Ghidra:

![Ghidra decompiler view of tls_callback_0 in Lab16-02.exe](images/13-lab2-tls-callback-ghidra.jpg)

```c
void tls_callback_0(undefined4 param_1,int param_2)
{
  HWND pHVar1;

  if (param_2 == 1) {
    pHVar1 = FindWindowA(s_OLLYDBG_00408050,(LPCSTR)0x0);
    if (pHVar1 != (HWND)0x0) {
      FUN_0040202d(0);
    }
  }
  if (param_2 == 2) {
    FUN_00401020();
  }
  return;
}
```

### Trap #1: `FindWindowA("OLLYDBG")` (`param_2 == 1` / `DLL_PROCESS_ATTACH`)

First, the moment the process attaches, it scans your open desktop windows for anything with the class name `"OLLYDBG"`. If it finds one, it calls `FUN_0040202d(0)`, which dives into the CRT termination routine (`FUN_0040204f`):

<details>
<summary>Full decompile of <code>FUN_0040204f</code> (unedited)</summary>

```c
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __cdecl FUN_0040204f(UINT param_1,int param_2,int param_3)
{
  HANDLE hProcess;
  undefined4 *puVar1;
  UINT uExitCode;

  if (DAT_0040a9b8 == 1) {
    uExitCode = param_1;
    hProcess = GetCurrentProcess();
    TerminateProcess(hProcess,uExitCode);
  }
  _DAT_0040a9b4 = 1;
  DAT_0040a9b0 = (undefined1)param_3;
  if (param_2 == 0) {
    if ((DAT_0040beb4 != (undefined4 *)0x0) &&
       (puVar1 = (undefined4 *)(DAT_0040beb0 - 4), DAT_0040beb4 <= puVar1)) {
      do {
        if ((code *)*puVar1 != (code *)0x0) {
          (*(code *)*puVar1)();
        }
        puVar1 = puVar1 + -1;
      } while (DAT_0040beb4 <= puVar1);
    }
    FUN_004020e8((undefined4 *)&DAT_00408018,(undefined4 *)&DAT_00408020);
  }
  FUN_004020e8((undefined4 *)&DAT_00408024,(undefined4 *)&DAT_00408028);
  if (param_3 != 0) {
    return;
  }
  DAT_0040a9b8 = 1;
                    /* WARNING: Subroutine does not return */
  ExitProcess(param_1);
}
```

</details>

Which is simply: kboom. Instant termination before you even reach main.

### Trap #2: `OutputDebugStringA` & Silent Corruption (`param_2 == 2` / `DLL_THREAD_ATTACH`)

The second branch (`param_2 == 2`) fires whenever a new thread is created and calls `FUN_00401020()`:

```c
void FUN_00401020(void)
{
  DWORD DVar1;

  SetLastError(0x3039);
  OutputDebugStringA(&DAT_0040804c);
  DVar1 = GetLastError();
  if (DVar1 == 0x3039) {
    DAT_0040a968 = DAT_0040a968 + '\x01';
  }
  return;
}
```

Here's why this trick is sneaky: when no debugger is attached, calling `OutputDebugStringA` fails to find a debugger to receive the message and overwrites the thread's LastError code. When a debugger IS attached, it catches the debug string cleanly, so `GetLastError()` still returns our custom `0x3039` value.

Notice that instead of crashing the program, it quietly increments `DAT_0040a968`—a global byte used later in the binary's password-decoding routine. That means if you only bypass `FindWindowA` and miss this check, the binary won't crash; it'll just quietly decode a garbage password so you waste hours chasing a fake result.

### Patching

Just NOP out the `FindWindowA` termination jump and nuke the `param_2 == 2` branch completely, and you're golden:

```c
void tls_callback_0(undefined4 param_1,int param_2)
{
  if (param_2 == 1) {
    FindWindowA(s_OLLYDBG_00408050,(LPCSTR)0x0);
  }
  return;
}
```

---

## Lab 3: Timing Traps & Intentional Crashes (`Lab16-03.exe`)

### Recon

Similar reading in DIE and PE-bear—wait, is this a gold mine or do I need to sleep?

![Detect It Easy scan of Lab16-03.exe](images/14-lab3-die.jpg)

![PE-bear entropy view of Lab16-03.exe](images/15-lab3-entropy.jpg)

Yes—finally, a snitch API call right in the import table: `GetTickCount` (alongside `QueryPerformanceCounter`).

![PE-bear import table of Lab16-03.exe showing GetTickCount and QueryPerformanceCounter](images/16-lab3-imports.jpg)

`GetTickCount` returns the number of milliseconds since the system booted. Malware calls it twice—once before a block of code and once right after—and subtracts the two timestamps. Under normal execution, a few instructions take 0–1 milliseconds. There are no crowded highways inside a CPU, so if that block suddenly takes longer than 1 millisecond, someone must be single-stepping through it in a debugger.

![Ghidra references to GetTickCount in Lab16-03.exe, two calls and one data reference](images/17-lab3-gettickcount-refs.jpg)

Let's open `FUN_004013d0()` in Ghidra to see what it's guarding:

```c
undefined4 FUN_004013d0(void)
{
  ...
  builtin_strncpy(local_2b0, "1qbz2wsx3edc", 0xd);
  builtin_strncpy(local_2a0, "ocl.exe", 8);
  ...
  FUN_004011e0((int)local_2a0);
  GetModuleFileNameA((HMODULE)0x0, &local_404, 0x10e);
  local_108 = _strrchr(&local_404, 0x5c);
  local_108 = local_108 + 1;
  iVar3 = _strncmp(local_2a0, local_108, 0x104);
  if (iVar3 == 0) {
    local_2b4 = WSAStartup(0x202, &local_298);
    if (local_2b4 == 0) {
      s = WSASocketA(2, 1, 6, 0, 0, 0);
      if (s == 0xffffffff) {
        uVar2 = 1;
      }
      else {
        local_2b8 = GetTickCount();
        FUN_00401000();
        local_2c0 = GetTickCount();
        if (1 < local_2c0 - local_2b8) {
          uRam00000000 = extraout_EDX;
          return 0;
        }
        FUN_00401300(local_2b0, (int)local_2f4, (int)&local_104);
        local_2c4 = gethostbyname(&local_104);
        if (local_2c4 == (hostent *)0x0) {
          uVar2 = 1;
        }
        else {
          local_2d4.sa_data._2_4_ = *(undefined4 *)*local_2c4->h_addr_list;
          uVar1 = htons(9999);
          local_2d4.sa_data[0] = (char)uVar1;
          local_2d4.sa_data[1] = (char)(uVar1 >> 8);
          local_2d4.sa_family = 2;
          local_2b4 = connect(s, &local_2d4, 0x10);
          ...
```

<details>
<summary>Full decompile of <code>FUN_004013d0</code> (unedited)</summary>

```c
undefined4 FUN_004013d0(void)
{
  u_short uVar1;
  undefined4 uVar2;
  SOCKET s;
  int iVar3;
  undefined4 extraout_EDX;
  undefined4 *puVar4;
  undefined4 *puVar5;
  CHAR local_404;
  undefined4 local_403 [67];
  undefined4 local_2f4 [8];
  sockaddr local_2d4;
  hostent *local_2c4;
  DWORD local_2c0;
  undefined4 local_2bc;
  DWORD local_2b8;
  int local_2b4;
  char local_2b0 [16];
  char local_2a0 [8];
  WSADATA local_298;
  char *local_108;
  char local_104;
  undefined4 local_103;

  builtin_strncpy(local_2b0,"1qbz2wsx3edc",0xd);
  builtin_strncpy(local_2a0,"ocl.exe",8);
  local_104 = '\0';
  puVar4 = &local_103;
  for (iVar3 = 0x3f; iVar3 != 0; iVar3 = iVar3 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  *(undefined2 *)puVar4 = 0;
  *(undefined1 *)((int)puVar4 + 2) = 0;
  puVar4 = &DAT_0040604c;
  puVar5 = local_2f4;
  for (iVar3 = 7; iVar3 != 0; iVar3 = iVar3 + -1) {
    *puVar5 = *puVar4;
    puVar4 = puVar4 + 1;
    puVar5 = puVar5 + 1;
  }
  *(undefined1 *)puVar5 = *(undefined1 *)puVar4;
  local_2bc = 0;
  local_404 = '\0';
  puVar4 = local_403;
  for (iVar3 = 0x43; iVar3 != 0; iVar3 = iVar3 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  *(undefined1 *)puVar4 = 0;
  FUN_004011e0((int)local_2a0);
  GetModuleFileNameA((HMODULE)0x0,&local_404,0x10e);
  local_108 = _strrchr(&local_404,0x5c);
  local_108 = local_108 + 1;
  iVar3 = _strncmp(local_2a0,local_108,0x104);
  if (iVar3 == 0) {
    local_2b4 = WSAStartup(0x202,&local_298);
    if (local_2b4 == 0) {
      s = WSASocketA(2,1,6,0,0,0);
      if (s == 0xffffffff) {
        uVar2 = 1;
      }
      else {
        local_2b8 = GetTickCount();
        FUN_00401000();
        local_2c0 = GetTickCount();
        if (1 < local_2c0 - local_2b8) {
          uRam00000000 = extraout_EDX;
          return 0;
        }
        FUN_00401300(local_2b0,(int)local_2f4,(int)&local_104);
        local_2c4 = gethostbyname(&local_104);
        if (local_2c4 == (hostent *)0x0) {
          uVar2 = 1;
        }
        else {
          local_2d4.sa_data._2_4_ = *(undefined4 *)*local_2c4->h_addr_list;
          uVar1 = htons(9999);
          local_2d4.sa_data[0] = (char)uVar1;
          local_2d4.sa_data[1] = (char)(uVar1 >> 8);
          local_2d4.sa_family = 2;
          local_2b4 = connect(s,&local_2d4,0x10);
          if (local_2b4 == -1) {
            uVar2 = 1;
          }
          else {
            FUN_00401060();
            Sleep(10000);
            uVar2 = 0;
          }
        }
      }
    }
    else {
      uVar2 = 1;
    }
  }
  else {
    uVar2 = 1;
  }
  return uVar2;
}
```

</details>

<details>
<summary><code>entry()</code> for reference, it calls <code>FUN_004013d0</code> (unedited)</summary>

```c
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void entry(void)
{
  DWORD DVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 *local_18;
  void *pvStack_14;
  undefined1 *puStack_10;
  undefined *puStack_c;
  undefined4 local_8;

  local_8 = 0xffffffff;
  puStack_c = &DAT_004050d8;
  puStack_10 = &LAB_00402370;
  pvStack_14 = ExceptionList;
  ExceptionList = &pvStack_14;
  DVar1 = GetVersion();
  _DAT_00408518 = DVar1 >> 8 & 0xff;
  _DAT_00408514 = DVar1 & 0xff;
  _DAT_00408510 = _DAT_00408514 * 0x100 + _DAT_00408518;
  _DAT_0040850c = DVar1 >> 0x10;
  iVar2 = FUN_0040221b(0);
  if (iVar2 == 0) {
    FUN_0040191b(0x1c);
  }
  local_8 = 0;
  FUN_00401efb();
  DAT_00408a04 = GetCommandLineA();
  DAT_0040854c = FUN_00401dc9();
  FUN_00401b7c();
  FUN_00401ac3();
  FUN_0040169f();
  _DAT_0040852c = DAT_00408528;
  uVar3 = FUN_004013d0(DAT_0040851c,DAT_00408520,DAT_00408528);
  FUN_004016cc(uVar3);
  FUN_0040193f(*(undefined4 *)*local_18,local_18);
  return;
}
```

</details>

Look at the full chain happening inside `FUN_004013d0`:

- **Filename guard:** First, it decrypts/mutates `"ocl.exe"` via `FUN_004011e0` (which uses `QueryPerformanceCounter` plus an exception handler behind the scenes to compute the expected name) and checks its own executable filename with `_strncmp`. If you didn't rename the binary properly, it bails out immediately (`uVar2 = 1`).
- **The `GetTickCount` stopwatch:** Once it initializes Winsock (`WSAStartup` + `WSASocketA`), it records `local_2b8 = GetTickCount()`, calls `FUN_00401000()` (which deliberately triggers an exception caught by its own Structured Exception Handler—something a debugger pauses on and slows way down), and grabs `local_2c0 = GetTickCount()`.
- **Deliberate NULL-pointer suicide:** If `1 < local_2c0 - local_2b8`, it executes `uRam00000000 = extraout_EDX;`—literally trying to write data to memory address `0x00000000`. Instant access violation, instant crash, and you never reach `FUN_00401300` (which uses the key `"1qbz2wsx3edc"` to decrypt the C2 domain and connect out on port 9999).

### Patching

To stop it from blowing itself up while we trace the C2 decryption, we NOP out the `1 < local_2c0 - local_2b8` jump (and the `uRam00000000` write) so execution flows straight into `FUN_00401300`:

```c
local_2b8 = GetTickCount();
FUN_00401000();
local_2c0 = GetTickCount();
// Timing check & NULL-pointer crash NOPed out
FUN_00401300(local_2b0, (int)local_2f4, (int)&local_104);
local_2c4 = gethostbyname(&local_104);
```

---

## Omar's Quick Rules for Anti-Debugging

- **Always check imports and `fs:[0x30]` / `gs:[0x60]` first:** Half of basic anti-debugging dies in the first two minutes if you scan imports for timing/debug APIs and search the disassembly for direct PEB reads.
- **Don't trust `main()` as the start of execution:** Always check PE-bear or Ghidra's symbol tree for `.tls` sections and `tls_callback` functions—if a binary crashes before hitting your main breakpoint, a TLS callback is almost always the culprit.
- **Patch statically when it's a crash/exit, patch dynamically when it's math:** If an anti-debug check just calls `ExitProcess`, deletes the file, or dereferences `0x00000000`, NOP the jump on disk and move on. If the check's return value feeds into a decryption key (like `OutputDebugStringA` in Lab 2), force the clean value in registers/memory so you don't corrupt the payload.

That's three anti-debugging playbooks down, and zero binaries left standing.

See you in the next teardown,

Omar ;)
