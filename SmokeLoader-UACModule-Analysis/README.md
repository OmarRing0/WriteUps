<p align="center">
  <img src="images/header-smokeloader.svg" alt="SmokeLoader (UACModuleSmokeLoader) Analysis" width="100%" />
</p>

# SmokeLoader (UACModuleSmokeLoader) analysis

| Field | Value |
| :--- | :--- |
| **Sample Name** | `random.exe` |
| **MalwareBazaar Signature** | `UACModuleSmokeLoader` |
| **First Seen** | `2025-05-23 14:09:17 UTC` |
| **File Size / Type** | `2,152,448 bytes` (~2.05 MB) · Win32 PE (`application/x-dosexec`) |
| **SHA-256** | `0b69da8d6c9a856b5180da500f2f2aa96b167716950b587077d6d751f776566d` |
| **SHA3-384** | `fd3217657c1402bcc3e0929f0eeddd8a326fad77a6d14e58de68de8e1a58b1e0b80f5da05756490401afe74253eb67d4` |
| **SHA-1** | `0e93062eace32de38513ac42971c3933f661f9a7` |
| **MD5** | `bdb4f311ac3575ac9f049d60cb417989` |
| **ImpHash** | `2eabe9054cad5152567f0699947a2c5b` |
| **SSDEEP** | `49152:8WmG46LjdWQ3ZDBrZofMzuxx+qHNTK+GOU:8KnzJDBVoauX+B+GO` |
| **TLSH** | `T1B8A533B888F29E3CDC3A067BF51E22DBC197FAB40EE8674F65B321753A85B655D80401` |
| **Protector / Packer** | Themida / WinLicense (unpacked via PE-sieve) |
| **Tools** | SysTorch, Detect It Easy (DIE), x64dbg, ScyllaHide, PE-sieve, Ghidra |

---

Digging through the internet never led to anywhere beautiful. Well, maybe sometimes it led us to good places, but the majority of time it doesn't. Or actually, the minority of time.

Today we will talk about how sometimes your digging through the internet can lead you to something you would regret for your life.

Okay, Omar, stop being dramatic. Not for life.

But at least for a while.

Uh, again, dramatic. Okay, maybe for a few days.

So today I decided to dig through MalwareBazaar, and I found a sample labeled **SmokeLoader** (`UACModuleSmokeLoader`), which means we're probably gonna have some smoke today. We're actually gonna smoke the malware today.

First of all, I went downloading it. Windows Defender, for some reason, didn't really detect it statically. So that might mean it is not very heavily obfuscated so that Windows flags it right away. Also, it might mean that the internal logic does not scream malicious. Or maybe it uses some tactic. So I've been analyzing it.

But before starting let me hit you with an ad, like the proton vpn ad but this time it is for [SysTorch](https://github.com/OmarRing0/SysTorch) my tool, the only difference is my tool actually works.
Anyways here is systorch finds on this malware before unpacking it detected it is using themdia and suggested using it's own tool to decrypt it
also it suggested starting dynamically which is a good advice here anyways lets get going

![SysTorch findings](images/Screenshot2026-12-15190551.png)

---

## Enter Themida

I'm analyzing it inside **Detect It Easy (DIE)**. We see very, very heavily packed signs. Actually, very heavily obfuscated and packed signs (and the 2.05 MB file size plus an ImpHash shared across thousands of LummaStealer, Stealc, and Healer builds is a dead giveaway of a commercial protector stub).

![DIE entropy view showing the section as packed](images/01-die-entropy-packed.png)

So we knew it would have lots of smoke, but apparently Detect It Easy says it uses **Themida**, a very aggressive protection system that uses anti-debuggers, uses whatever. So for the person reading this, you might not even know what I'm talking about. Let's just say it is almost like a nuclear weapon of reverse engineering.

![Hex view of the .taggant section](images/02-pe-bear-taggant-hex.png)

![Section headers with raw and virtual layout](images/03-pe-bear-sections.png)

![Imports table with only lstrcpy](images/04-pe-bear-imports-lstrcpy.png)

So we had to be careful that using debugging right away might not be a good option because Themida can detect it right away, so we had to think about other ways.

Actually, 3 ways came to my mind:

1. **Beating it statically**: which is very impossible to beat Themida statically. Actually, not impossible, but it's not worth the effort at all. Actually, it is borderline impossible, and that's why such a protection system is made.
2. **Hooking `VirtualProtect` and `VirtualAlloc`**: the classic beating of packers, but again, the issue is Themida is made to avoid such things. It's made with heavy anti-debugging, heavy CRC, anti-VM checks, heavy checksum everything, so you cannot really dig into it normally.
3. **Using another third-party program**: like **PE-sieve** or **UnLicense**. UnLicense is especially meant for Themida, and I didn't want to use it. Actually, it is an option for you to use it, but let's see what I did.

---

## Unpacking with PE-sieve

So I first tried to load it into the debugger, and I used **ScyllaHide**, with the option called **Themida**, so it does not really detect it, and it actually did a good job.

But the main issue was: the packer itself got an unhandled exception, so it throws a fault on purpose so the debugger cannot handle it, only the main program can handle it. So as normal, I decided to add an exception rule so that whenever there is an access violation or whatever, you let the program handle it itself.

And the problem was it kept going on for a while, and a while, and a while.

No joke, I kept it running for about **30 minutes**, and it didn't even load half of it. So we can say it's using maybe very heavy options, or maybe VMware was slow, or actually the debugger was doing about 1,000 events per second (which isn't really much due to the overhead), so it doesn't really matter for us.

Anyways, I kept trying to load it, but for some reason it didn't finish. Maybe it was using anti-VM techniques, so I decided to go with the two options: either **UnLicense** (which I don't really prefer) or **PE-sieve**.

![UnLicense command line and OEP tracing](images/16-unlicense-command.png)

I used **PE-sieve**, and it actually stole the unpacked dump.

![Process list showing the sample and PE-sieve's target](images/14-process-hacker-process-list.png)

![PE-sieve report of the dumped modules](images/15-pe-sieve-report.png)

How does it do it? PE-sieve actually takes a look at the version on disk and the version currently in memory, and it sees: *"oh, what changed?"* Like, this was supposed to run, but none of this was in the original file. So it takes the unpacked code in memory and dumps it for you, which is good because it also managed to steal the import table and `API_resolve` for us (even though `API_resolve` resolved imports dynamically outside the original `.exe`).

---

## Ghidra and PEB spoofing

So I opened the dump in **Ghidra**, and I decided to look at the defined strings. Right away, it screams something suspicious, stuff like `explorer.exe`, `cmd.exe`, `EFI PART`, `SeShutdownPrivilege`, very, very shady.

Now, I'm not gonna go through every single instruction of how I reversed it because that's not why I wrote this blog, nor why you are probably reading this. It was just very heavily obfuscated and packed, like any malware. I think Themida succeeded at leaving its fingerprint, so we didn't have an easy time statically analyzing it.

Anyways, as I told you, the program does not really use direct API calls, so while reading the program you wouldn't read something like `WriteFile`, `GetTempPathA`, or `GetModuleFileNameA` explicitly. That's one of the core functions that makes it hard to statically analyze: `API_resolve`, where the program maps out the hashed functions and their DLL equivalents. Anyway, I managed to rename the variables and functions so it looks readable to you.

![APIresolve mapping hashes to API names](images/05-ghidra-apiresolve.png)

Then the next function right away: it does not want to run the payload right away. Something normal, because this process requires admin privileges to do whatever it's going to do. It cannot just run as a normal process (which is the case with lots of malwares, and this one is no different).

![ensure_admin_uac_bypass deciding whether elevation is needed](images/06-ghidra-ensure-admin-uac-bypass.png)

So what does it do?

First of all, it does something pretty interesting. It knows that if it's shown right away as a normal process, Windows will know its integrity level and how trusted or untrusted it is. So the malware decides to be a **skinwalker**, something you'd see in a movie, except here it's malware, and it decides to steal the identity of `explorer.exe` (via PEB spoofing). So the malware looks like a completely normal `explorer.exe` process to Windows checking it.

![spoof_peb_explorer rewriting the PEB path](images/07-ghidra-spoof-peb-explorer.png)

Then after doing that, it checks the integrity level: *"did my message work?"*

The malware itself is like a worried mafia boss, it's just checking whether the plan succeeded. It checks its own integrity level (`GetTokenInformation`), and if its integrity RID is above `0x2000` (Medium Integrity, i.e., High Integrity / Admin), it basically gives a thumbs up, and all good.

![Integrity level check using GetTokenInformation](images/08-ghidra-integrity-check.png)

---

## What it does next

Anyways. I mean, okay, what's next?

So I'm sure you're really amazed by the reading right now, and most likely you don't really want to sleep today and keep reading this for, like, 3 days. Yeah, you know, don't worry, I will post more stuff. You don't have to worry and cry about it. Don't worry.

So anyways, what does the malware do if the bypass does not work? Like, is it going to scream or cry?

No, actually, it has a good plan. And this is what maybe is about being a good malware developer.

Short summary: it tries to run `cmd.exe`, and from there it does privilege escalation via the COM Elevation Moniker (`Elevation:Administrator!new:`), like improving its own privilege. And just like that, it got itself promoted.

![ElevateProccess calling CoGetObject with the moniker](images/09-ghidra-elevate-process.png)

After it ensures that the UAC bypass is done, but what's UAC? So, you know, this thing when you were probably running very shady programs on your PC and the guy on YouTube said in a very interesting Indian accent, *"you have to run the program as an administrator."* This means the program does not really have the privileges needed to be run as admin, but some programs, like `explorer.exe` or whatever, already got the privilege, so Windows does not want to bother you with this screen whenever this program wants to run things. So it doesn't show the screen, but for normal programs, of course it does.

That's why this thing was trying to spoof being `explorer.exe`, so it gets the permissions already.

---

## Checking for a previous infection

Anyways, what does the program do after this?

Actually, it does an interesting check. It checks if it already infected this PC once, and doing this is very interesting because it doesn't want to do injection twice, because if it did, it might mess stuff up. It might destroy things. It might maybe even remove the encryption itself, or whatever is done there. I didn't find this, but I assume it could be deliberate encryption or whatever, because why would it care about not doing it twice if it's not encryption?

![AlreadyInfectedCheck creating a named mutex](images/10-ghidra-already-infected-check.png)

---

## System checks

Anyways. After making sure it's not infected already, it does a weird function called `getNumber`, which is just using `GetTickCount` and whatever to generate a number. I would say this is just a random number generator. I don't know what it's used in yet, but whatever.

Then we get into the system checks after all these interesting checks are done:

1. First of all, the malware checks: are you running on 64-bit, running on 32-bit, or whatever?
2. Then it checks: are you using any normal Windows system? Unless it is Windows XP, it's all good. So if it's not Windows XP, it will run the malware right away.

---

## The MBR payload

But how is it going to run it?

It will simply load an empty buffer (`0x46CD50`), and it will use it to get the payload. There is a `payload` function. However, I didn't dive deep into how the payload is done or loaded or whatever in the main story because it's just a 16-bit program, and here is the plot twist: when I actually looked at the 16-bit disassembly, it turned out to be standard Windows Vista+ MBR bootstrap code (complete with `"Invalid partition table"`, `"Error loading operating system"`, and `"Missing operating system"`).

Wait, so is it even malware?!

Yes. Right next to those strings sit `"EFI PART"`, `"PT_EFI_PARTITION"`, `"PT_RAW_DATA"`, and `"\\\\.\\PHYSICALDRIVE0"`. It checks the disk's partition scheme, loads the MBR buffer, and overwrites Sector 0 directly, wiping out the live partition table / GPT header before enabling `SeShutdownPrivilege` and forcing a reboot.

![MBRWiper choosing the payload path](images/11-ghidra-mbr-wiper.png)

![MBRCorrupter opening the physical drive and writing sector 0](images/12-ghidra-mbr-corrupter.png)

![Shutdown enabling SeShutdownPrivilege and forcing a reboot](images/13-ghidra-shutdown.png)

> **Fun fact:** Every valid MBR has to end with the exact two magic bytes `0x55AA` at the end of its 512 bytes (been a rule since 1981). Even if you drop standard Windows boot code onto Sector 0, wiping out the partition table or overwriting an `EFI PART` GPT header leaves your BIOS staring at a disk with no valid OS partitions on the next boot.

Someone might say this is a legitimate driver. Yeah, sure it could be, but I doubt any legitimate driver would use Themida, spoof its PEB as `explorer.exe`, abuse `Elevation:Administrator!new:`, or grab `SeShutdownPrivilege` to reboot your machine right after touching `\\.\PhysicalDrive0`. Why would it do all of that? If it was a legitimate program, it would just do the "run as an administrator" thing, and you would see a pop-up. Why would it want to disable the pop-up?

Anyways. You know what happens if you were actually running this on your real PC instead of a VM? One reboot and Windows is gone.

---

## 16-bit MBR disassembly

<details>
<summary>Full 16-bit MBR Disassembly (0x0600 relocated bootstrap)</summary>

```nasm
BITS 16
ORG 0x0600

start:
    xor     ax, ax
    mov     ss, ax
    mov     sp, 0x7C00              ; Stack grows down from 0x0000:0x7C00
    mov     es, ax
    mov     ds, ax
    mov     si, 0x7C00              ; Copy MBR from 0x7C00...
    mov     di, 0x0600              ; ...to 0x0600
    mov     cx, 0x0100              ; 256 words = 512 bytes
    rep     movsw
    push    ax
    push    relocated_entry         ; 0x061C
    retf                            ; Far jump to 0x0000:0x061C

relocated_entry:
    sti
    mov     cx, 4                   ; 4 primary partition entries
    mov     bp, 0x07BE              ; Offset of partition table (0x0600 + 0x1BE)

check_partition:
    cmp     byte [bp + 0], 0x00
    jl      found_active_partition  ; Bit 7 set (0x80) = active bootable partition
    jnz     invalid_partition_err   ; Any non-zero value other than 0x80 is invalid
    add     bp, 0x10                ; Advance to next 16-byte partition entry
    loop    check_partition
    int     0x18                    ; No active partition found -> BIOS boot failure

found_active_partition:
    mov     [bp + 0], dl            ; Save BIOS boot drive number
    push    bp
    mov     byte [bp + 0x11], 5     ; Set disk read retry counter = 5
    mov     byte [bp + 0x10], 0     ; Clear LBA-supported flag

    ; Check if BIOS supports INT 13h LBA extensions
    mov     ah, 0x41
    mov     bx, 0x55AA
    int     0x13
    pop     bp
    jc      read_sector_loop
    cmp     bx, 0xAA55
    jnz     read_sector_loop
    test    cx, 0x0001              ; Fixed disk access subset supported?
    jz      read_sector_loop
    inc     byte [bp + 0x10]        ; Mark LBA extensions as available

read_sector_loop:
    pushad
    cmp     byte [bp + 0x10], 0
    jz      chs_read                ; Fall back to CHS if LBA not supported

lba_read:
    push    dword 0                 ; Upper 32 bits of 64-bit LBA = 0
    push    dword [bp + 8]          ; Lower 32 bits = partition start LBA
    push    word 0x0000             ; Destination segment = 0x0000
    push    word 0x7C00             ; Destination offset  = 0x7C00
    push    word 1                  ; Read 1 sector
    push    word 0x0010             ; Disk Address Packet (DAP) size = 16 bytes
    mov     ah, 0x42                ; BIOS Extended Read
    mov     dl, [bp + 0]            ; Drive number
    mov     si, sp                  ; DS:SI points to DAP on stack
    int     0x13
    lahf
    add     sp, 0x10                ; Clean DAP off stack
    sahf
    jmp     check_read_result

chs_read:
    mov     ax, 0x0201              ; AH=02h (Read), AL=01h (1 sector)
    mov     bx, 0x7C00              ; ES:BX = 0x0000:0x7C00
    mov     dl, [bp + 0]            ; Drive
    mov     dh, [bp + 1]            ; Head
    mov     cl, [bp + 2]            ; Sector
    mov     ch, [bp + 3]            ; Cylinder
    int     0x13

check_read_result:
    popad
    jnc     verify_vbr_signature    ; Read succeeded
    dec     byte [bp + 0x11]        ; Decrement retry counter
    jnz     reset_disk_and_retry
    cmp     byte [bp + 0], 0x80     ; Failed on primary HDD (0x80)?
    jz      os_load_err
    mov     dl, 0x80                ; Retry forcing drive 0x80
    jmp     found_active_partition

reset_disk_and_retry:
    push    bp
    xor     ah, ah                  ; AH=00h: Reset disk system
    mov     dl, [bp + 0]
    int     0x13
    pop     bp
    jmp     read_sector_loop

verify_vbr_signature:
    cmp     word [0x7DFE], 0xAA55   ; Verify VBR ends with 0x55AA magic
    jnz     missing_os_err

    ; Enable A20 gate via 8042 keyboard controller
    push    word [bp + 0]
    call    wait_8042
    jnz     check_tpm
    cli
    mov     al, 0xD1                ; Write output port
    out     0x64, al
    call    wait_8042
    mov     al, 0xDF                ; Enable A20 bit
    out     0x60, al
    call    wait_8042
    mov     al, 0xFF                ; Pulse output port
    out     0x64, al
    call    wait_8042
    sti

check_tpm:
    mov     ax, 0xBB00              ; TCG_StatusCheck
    int     0x1A
    and     eax, eax
    jnz     boot_vbr
    cmp     ebx, 'TCPA'
    jnz     boot_vbr
    ; (Hashes VBR into TPM PCR 4 via INT 1Ah, AX=BB07h if TPM is present)

boot_vbr:
    pop     dx                      ; Restore boot drive in DL
    xor     dh, dh
    jmp     0x0000:0x7C00           ; Jump to partition Volume Boot Record

; --- Error Handling & Halt ---
print_error_and_halt:
    lodsb
    cmp     al, 0
    jz      halt_cpu
    mov     bx, 0x0007
    mov     ah, 0x0E                ; BIOS teletype character print
    int     0x10
    jmp     print_error_and_halt

halt_cpu:
    hlt
    jmp     halt_cpu
```

</details>

---

## Indicators of Compromise (IOCs) & YARA

| Indicator Type | Value | Notes |
| :--- | :--- | :--- |
| Packed Sample SHA-256 | `0b69da8d6c9a856b5180da500f2f2aa96b167716950b587077d6d751f776566d` | Uploaded to MalwareBazaar as `random.exe` (UACModuleSmokeLoader) |
| Packer / Protector | Themida / WinLicense (`oreans32.sys`, `oreansx64.sys`) | |
| ImpHash | `2eabe9054cad5152567f0699947a2c5b` | Unpacked via PE-sieve |
| UAC Bypass Moniker | `Elevation:Administrator!new:` | Paired with PEB masquerading as `explorer.exe` |
| Target Device | `\\.\PHYSICALDRIVE0` | Direct raw Sector 0 overwrite (`EFI PART` / `PT_EFI_PARTITION` checks) |
| Privilege / Reboot | `SeShutdownPrivilege` | Forces immediate reboot after boot-sector overwrite |

```yara
rule UACModuleSmokeLoader_Themida_MBR_GPT_Wiper {
    meta:
        author = "Omar Salah (OMARRING0)"
        description = "Detects unpacked UACModuleSmokeLoader MBR/GPT wiper utilizing PEB spoofing and COM Elevation Moniker"
        sha256 = "0b69da8d6c9a856b5180da500f2f2aa96b167716950b587077d6d751f776566d"
        date = "2026-12-15"
    strings:
        $drive = "\\\\.\\PHYSICALDRIVE0" ascii wide
        $uac = "Elevation:Administrator!new:" wide
        $priv = "SeShutdownPrivilege" ascii wide
        $gpt1 = "EFI PART" ascii wide
        $gpt2 = "PT_EFI_PARTITION" ascii wide
        $mbr_err = "Invalid partition table" ascii
    condition:
        uint16(0) == 0x5A4D and
        $drive and $uac and $priv and ($gpt1 or $gpt2) and $mbr_err
}
```

Anyways, enough with the talking.

As always, see you once again, Omar ;)
