<p align="center">
  <img src="images/header-medusa.svg" alt="MedusaLocker Ransomware Analysis" width="100%" />
</p>

# MedusaLocker Ransomware Analysis

| Field | Value |
| :--- | :--- |
| **Family** | `MedusaLocker` (Ransomware) |
| **File Type / Packing** | Win32 PE · Native C++ (Unpacked) |
| **Mutex GUID** | `{8761ABBD-7F85-42EE-B272-A76179687C63}` |
| **Registry Marker** | `HKCU\SOFTWARE\MDSLK` (`Self`) |
| **Encryption** | Hybrid `RSA + AES` (local volumes &amp; SMB shares) |
| **MITRE ATT&amp;CK** | `T1486`, `T1490`, `T1548.002`, `T1489` |
| **Tools** | Ghidra |

---

Imagine you're having a peaceful evening, just going out to get some groceries perhaps, or just saving the planet if you were me. You go back home, you try to open the door, but it seems like the keys are not working. You try all the keys and still not working, then you spot a paper on the door saying, *"Contact me, I changed your lock."* That's what we are dealing with.

The classic scary ransomware, oh yeah, that's actually a very fancy term to call a thief.

Yeah, now I have enough confidence to insult ransomwares and the virus creators, because officially I'm a malware hunter now.

So, first of all, how does the code work?

First of all, it was not really encrypted or packed, so it was relatively easy to go and analyze it statically. So I jumped to Ghidra right away.

From the first look at the strings, we see stuff like `locker` and `locked`, shadow-copy deletion commands, and the ransom note template, so even if we didn't know this is ransomware, just looking at strings makes it a very easy guess.

The code was not really straightforward, but at least it wasn't scattered too much, so it wasn't really that tough of a job to dive in.

---

## Code Flow (`FUN_00406130`)

### 1. Single-Instance Check & Privilege Escalation

First of all, the code checks if this ransomware has already run before or not using a hardcoded GUID mutex. If an instance is already running, it immediately terminates so two copies don't step on each other while encrypting the same files.

![IsInstanceAlreadyRunning and the GUID mutex name](images/01-isinstancealreadyrunning-mutex.png)

If it wasn't running, as we all know, the classic thing malware does is check its permissions to see if the process is elevated or not (`IsProcessElevated`).

![IsProcessElevated reading the token elevation](images/02-isprocesselevated.png)

If it's not elevated, it abuses the **COM Elevation Moniker** (`Elevation:Administrator!new:`) via `CoGetObject` to silently elevate the current process.

![Elevation through the COM moniker and CoGetObject](images/03-uac-elevation-cogetobject.png)

### 2. Disabling the UAC Prompt

After elevation, naturally Windows would pop up the UAC screen, and the ransomware does not want to give you the option to see it because you might hit "No." So it immediately tries to kill that pop-up by going to the registry and setting `EnableLUA = 0` and `ConsentPromptBehaviorAdmin = 0`.

![RemovePOPup editing the UAC registry values](images/04-removepopup-disable-uac.png)

> **Note:** Setting `EnableLUA = 0` turns off UAC entirely, not just the prompt, and it only takes effect after a reboot.

### 3. Admin Check & `MDSLK` Marker Key

Afterwards, it checks if elevation succeeded, tagging internal logs as `[LOCKER] Priv: ADMIN` if it worked or `[LOCKER] Priv: USER` if it didn't.

![Admin or user label selection](images/05-admin-user-check.png)

Then it creates a registry marker key called `HKCU\SOFTWARE\MDSLK` (value: `Self`). This is not a standard Windows thing; it's a well-known marker that MedusaLocker uses.

![RegKeyCreate writing the MDSLK key](images/06-regkeycreate-mdslk.png)

### 4. COM & Configuration Setup

Next, we start initializing Windows COM (`CoInitializeEx` and `CoInitializeSecurity`) and the internals it needs later. Why does it initialize all this first? Because in Windows you can't just use these subsystems right away, think of it like a car engine you have to warm up first so you can use it later.

![CoInitializeEx and CoInitializeSecurity setup](images/07-coinitialize-crypto.png)

And definitely, as malware analysts, we don't care about every boilerplate line of that setup. I'm not here to do a 7 AM lecture. I mean, if I'm here to do it, I'm the last person on Earth because I don't think I've ever attended a 7 AM lecture. Unless I was sleeping, for sure.

Anyway, after setup it loads its configuration block, sets up the URL and victim ID placeholders (`{{IDENTIFIER}}` and `{{URL}}`) for the ransom note (definitely not an ad in the middle of the code), and stores its static target/exclusion lists, including programs like Office and chat tools. Maybe this is the only common factor between ransomware and IT: they sometimes forget about the programs. Anyways.

### 5. Persistence

Interestingly enough, we see that the program sets up persistence (referencing `svhost`). What is it doing actually? Well, it's almost like it got Alzheimer's, so it needs to tell Windows to repeat this task on a recurring timer. It's a tactic to stay in the system: if it gets interrupted or removed, it comes right back and catches newly added files. Also, I imagine even if you pay them and they decrypt your data, they could just relaunch again and make you deal with them all over. And of course this would happen, you are not dealing with some messiah, you are just dealing with thieves.

### 6. Stopping Windows Services

Remember the very lame IT joke I used for the list of programs? Later on, the malware runs a loop that stops all of these Windows services so open file handles (databases, accounting files, VMs, security tools) don't block encryption. And if you think that was the worst thing today, actually not.

![Service stop loop, part 1](images/09-services-stop-loop-1.png)

![Service stop loop, part 2](images/10-services-stop-loop-2.png)

Stopping these services terminates their associated background executables:

| Vendor / Product | Service (Executable) |
| :--- | :--- |
| **Microsoft SQL Server** | `sqlservr.exe` (`sqlservr`), `SQLAGENT.EXE` (`sqlagent`), `sqlbrowser.exe` (`sqlbrowser`), `sqlwriter.exe` (`sqlwriter`), `msmdsrv.exe` (`msmdsrv`), `sqladhlp.exe` (`sqladhlp` / `SQLADHLP`) |
| **SAP / Sybase SQL Anywhere** | `dbsrv12.exe` (`dbsrv12`), `dbeng8.exe` (`dbeng8`) |
| **Symantec / Norton Antivirus** | `DefWatch.exe` (`DefWatch`), `Rtvscan.exe` (`RTVscan`), `ccSvcHst.exe` (`ccEvtMgr`, `ccSetMgr`), `SavRoam.exe` (`SavRoam`) |
| **Qihoo 360 Antivirus** | `ZhuDongFangYu.exe` (`zhudongfangyu`) |
| **Intuit QuickBooks** | `QBIDPService.exe` (`QBIDPService`), `QBCFMonitorService.exe` (`QBCFMonitorService`), `QBDBMgrN.exe` (`Intuit.QuickBooks.FCS`) |
| **VMware** | `vmware-usbarbitrator64.exe` (`vmware-usbarbitrator64`), `vmware-converter.exe` (`vmware-converter`) |
| **Web / Java Wrappers** | `tomcat6.exe` (`tomcat6`), `wrapper.exe` (`wrapper`), `Culserver.exe` (`Culserver`) |

### 7. Killing Running Processes

Right after the service loop, `FUN_00406130` calls `TerminateAllprocess` via Toolhelp snapshots (`CreateToolhelp32Snapshot` / `TerminateProcess`) to kill all of these running executables:

![Toolhelp snapshot loop calling TerminateProcess](images/11-terminate-processes-toolhelp.png)

| Category | Target Processes |
| :--- | :--- |
| **Office & Runtime** | `winword.exe`, `java.exe`, `httpd.exe`, `tomcat6.exe` |
| **Database Engines** | `sqlservr.exe`, `sqlmangr.exe`, `sqlbrowser.exe`, `MsDtSrvr.exe`, `fdlauncher.exe`, `fdhost.exe`, `wxServer.exe`, `wxServerView`, `QuickBooksQBW32.exe`, `QBDBMgr.exe`, `qbupdate.exe`, `QBCFMonitorService.exe`, `QBIDPService.exe`, `axlbridge.exe` |
| **Antivirus / Security** | `RTVscan.exe`, `Defwatch.exe`, `360se.exe`, `360doctor.exe`, `wdswfsafe.exe`, `ZhuDongFangYu.exe`, `GDscan.exe` |
| **Other Server Tools** | `RAgui.exe`, `supervise.exe`, `Culture.exe` |

I don't know at this point, are we just trying to empty the PC to use it for its own purposes or what, like you are not leaving it to anyone. Wow. What a lame sense of humor, Omar.

### 8. Wiping Backups & Recovery

Anyways, after terminating all those processes, ransomware cannot be tricked very easily, because usually you have snapshots or system backups, and you don't imagine how much that ruins a ransomware's day. So this one takes a three-pass measure to delete all backups and whatever recovery options you got. And not only that, it does something I don't even do in my room, which is emptying the Recycle Bin. Good job, ransomware. Your mom raised you well.

![Recovery-killing commands and EmptyRecycleBin](images/12-shadow-copy-recovery-commands.png)

The recovery-killing commands visible in the strings:

* `vssadmin.exe Delete Shadows /All /Quiet`
* `bcdedit.exe /set {default} recoveryenabled no` *(label truncated in Ghidra decompiler view)*
* `bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures` *(label truncated in Ghidra decompiler view)*
* `wbadmin DELETE SYSTEMSTATEBACKUP` *(two variants)*
* `wmic.exe SHADOWCOPY /nointeractive`

Then it checks `EnableLinkedConnections` in the registry and toggles it on, allowing an elevated admin process to see mapped SMB network drives from the standard user's session so network shares don't escape encryption.

### 9. System Path Exclusions

Then it resolves where the core system files live (user profile, ProgramData, Windows system directories). It wants to know what it shouldn't mess with, so it doesn't brick Windows before you can even open the ransom note.

![Known folder paths the malware resolves](images/13-system-paths.png)

### 10. Drive Enumeration & Encryption

And then just more compiler plot, and then it enters its encryption loop (re-scanning every 60 seconds via `Sleep(60000)` for newly mounted drives) and encrypts your files with **RSA + AES**. I don't think you would really care about the encryption details once your files are locked. I looked into it to see if there were any glitches or crypto flaws we could exploit for free decryption, I didn't find any. Just straight encryption, and nothing you can do about it except avoidance and offline backups.

![Drive enumeration with FindFirstVolumeW](images/08-drive-enumeration-findfirstvolume.png)

![GetDrivers feeding EncryptFiles](images/14-getdrivers-encryptfiles.png)

![EncryptFile duplicating the key and renaming the file](images/15-encryptfile.png)

### 11. Network Shares

Then it sweeps the local subnet and enumerates SMB shares (`ScanSubnetAndEnumShare`), feeding any reachable network paths right into `EncryptFiles` too.

![ScanSubnetAndEnumShare feeding EncryptFiles](images/16-subnet-enum-share-encrypt.png)

And after all of this, I don't think there is anything left for the malware to do except just exploding your PC.

And that's how we tore apart MedusaLocker today. We also grabbed the onion URL, contact emails, and the ransom note, which is kinda lame tbh, looks like the dev used all his brain power on the C++ code and none on the spell-checker. Anyways, here are the IOCs and YARA rule.

---

## Indicators of Compromise (IOCs)

| Indicator | Type | Notes |
| :--- | :--- | :--- |
| `http://gvlay6u4g53rxdi5.onion/` | Onion URL | Hardcoded string at `0x00496e20` |
| `unlockmeplease@protonmail.com` | Email | Operator contact from ransom note |
| `unlockmeplease@airmail.cc` | Email | Operator contact from ransom note |
| `{8761ABBD-7F85-42EE-B272-A76179687C63}` | Mutex GUID | Single-instance check (matches Cisco Talos MedusaLocker reporting) |
| `HKCU\SOFTWARE\MDSLK` (value: `Self`) | Registry | MedusaLocker marker key |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` (`EnableLUA`, `ConsentPromptBehaviorAdmin`) | Registry | UAC suppression values (`RemovePOPup`) |

---

## YARA Rule

```yara
rule MedusaLocker_Ransomware_Static {
    meta:
        description = "Detects MedusaLocker ransomware based on extracted strings and IOCs"
        author = "Omar"
        date = "2026-12-17"
    strings:
        $mutex = "{8761ABBD-7F85-42EE-B272-A76179687C63}" wide ascii
        $reg_key = "SOFTWARE\\MDSLK" wide ascii
        $reg_val = "Self" wide ascii
        $priv_admin = "[LOCKER] Priv: ADMIN" wide ascii
        $priv_user = "[LOCKER] Priv: USER" wide ascii
        $uac_bypass = "Elevation:Administrator!new:" wide ascii
        $onion = "gvlay6u4g53rxdi5.onion" wide ascii
        $email1 = "unlockmeplease@protonmail.com" wide ascii
        $email2 = "unlockmeplease@airmail.cc" wide ascii
        $note_id = "{{IDENTIFIER}}" ascii
    condition:
        uint16(0) == 0x5A4D and (
            $reg_key or
            ($priv_admin and $priv_user) or
            $onion or
            3 of ($mutex, $reg_val, $uac_bypass, $email1, $email2, $note_id)
        )
}
```

---

## Ransom Note

<details>
<summary>View raw ransom note text</summary>

```text
Your personal ID:
{{IDENTIFIER}}

/!\ YOUR COMPANY NETWORK HAS BEEN PENETRATED /!\
ALL YOUR IMPORTANT FILES HAVE BEEN ENCRYPTED!

YOUR FILES ARE SAFE! JUST MODIFIED ONLY. (RSA+AES)

ANY ATTEMPT TO RESTORE YOUR FILES WITH THIRD-PARTY SOFTWARE
WILL PERMENANTLY DESTROY YOUR FILE.
DO NOT MODIFY ENCRYPTED FILES. DO NOT RENAME ENCRYPTED FILES.

NO SOFTWARE AVAILABLE ON INTERNET CAN HELP YOU. WE ONLY HAVE
SOLUTION TO YOUR PROBLEM.

WE GATHERED HIGHLY CONFIDENTIAL/PERSORNAL DATA. THESE DATA
ARE CURRENTLY STORED ON A PRIVATE SERVER. THIS SERVER WILL BE
IMMEDIATELY DESTROYED AFTER YOUR PAYMENT. WE ONLY SEEK MONEY
AND DO NOT WANT TO DAMAGE YOUR REPUTATION. IF YOU DECIDE TO
NOT PAY, WE WILL RELEASE THIS DATA TO PUBLIC OR RE-SELLER.

YOU WILL CAN SEND US 2-3 NON-IMPORTANT FILES AND WE WILL
DECRYPT IT FOR FREE TO PROVE WE ARE ABLE TO GIVE YOUR FILES
BACK.

Contact us for price and get decryption software.

{{URL}}
* Note that this server is available via Tor browser only

Follow the instructions to open the link:
1. Type the addres "https://www.torproject.org" in your Internet browser. It opens the Tor site.
2. Press "Download Tor", then press "Download Tor Browser Bundle", install and run it.
3. Now you have Tor browser. In the Tor Browser open "{{URL}}".
4. Start a chat and follow the further instructions.

If you can't use the above link, use the email:
unlockmeplease@protonmail.com
unlockmeplease@airmail.cc

MAKE CONTACT AS SOON AS POSSIBLE. YOUR DECRYPTION KEY IS ONLY STORED
TEMPORARLY. IF YOU DON'T CONTACT US WITHIN 72 HOURS, PRICE WILL BE HIGHER.
```

</details>

---

Anyways, see you next time. Omar ;)
