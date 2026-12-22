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

Imagine having a peaceful evening—going out to grab groceries, or maybe saving the planet if you're me. You come back home, try to unlock your front door, and none of your keys work. Then you spot a note taped to the door: *"Contact me, I changed your locks."*

That is ransomware. A very fancy word for a thief with a soldering iron.

Now let's tear this one apart.

---

## Initial Triage

Unlike heavily armored binaries wrapped in Themida, this **MedusaLocker** sample was **unpacked native C++**, making it straightforward to load directly into Ghidra for static analysis.

A quick look at the strings immediately gave away the family and intent—references to `locker`, `locked`, shadow-copy destruction commands, and an embedded ransom-note template made it clear what we were dealing with before even stepping into the entry point.

---

## Execution Flow (`FUN_00406130`)

### 1. Single-Instance Mutex & Privilege Escalation

The malware opens by checking whether another instance is already running via a hardcoded GUID mutex. If the mutex already exists, it exits immediately so two instances do not trip over each other while encrypting the same files.

![IsInstanceAlreadyRunning and the GUID mutex name](images/01-isinstancealreadyrunning-mutex.png)

Next, it checks its current token elevation level (`IsProcessElevated`). If it is not running with administrative privileges, it abuses the **COM Elevation Moniker** (`Elevation:Administrator!new:`) via `CoGetObject` to silently escalate its own process.

![IsProcessElevated reading the token elevation](images/02-isprocesselevated.png)

![Elevation through the COM moniker and CoGetObject](images/03-uac-elevation-cogetobject.png)

### 2. Disabling UAC Prompts

Once elevated, the malware avoids tipping off the user by tampering with Windows UAC registry values—setting `EnableLUA = 0` and `ConsentPromptBehaviorAdmin = 0`.

![RemovePOPup editing the UAC registry values](images/04-removepopup-disable-uac.png)

> **Note:** Setting `EnableLUA = 0` disables User Account Control entirely rather than just suppressing the prompt, and only takes full effect after a reboot.

### 3. Admin Label & `MDSLK` Marker Key

After verifying whether elevation succeeded (tagging internal logs with `[LOCKER] Priv: ADMIN` or `[LOCKER] Priv: USER`), the sample writes a classic MedusaLocker marker key to the registry: `HKCU\SOFTWARE\MDSLK` (value: `Self`).

![Admin or user label selection](images/05-admin-user-check.png)

![RegKeyCreate writing the MDSLK key](images/06-regkeycreate-mdslk.png)

### 4. COM Initialization & Configuration Setup

Next, the binary calls `CoInitializeEx` and `CoInitializeSecurity` to initialize **Windows COM** (required for interacting with OS interfaces like Shell/WMI/monikers).

![CoInitializeEx and CoInitializeSecurity setup](images/07-coinitialize-crypto.png)

From there, it loads its embedded configuration block, populates the `{{IDENTIFIER}}` (victim ID) and `{{URL}}` placeholders inside the ransom-note template, and prepares its lists of targeted processes, Windows services, and exclusions.

### 5. Persistence

MedusaLocker does not trust a single pass to finish the job. It drops a persistence mechanism referencing `svhost` to re-execute itself on a recurring schedule. That serves two purposes: ensuring encryption resumes if the machine reboots mid-run, and giving the binary a chance to catch newly added files later. (Because nothing says *"trustworthy business partner"* like installing a timer to lock your house again.)

### 6. Terminating Windows Services

Before touching user data, the malware iterates through a hardcoded list of Windows services and stops them so open file handles do not block encryption. Databases, accounting software, backup utilities, and security tools are all on the chopping block.

![Service stop loop, part 1](images/09-services-stop-loop-1.png)

![Service stop loop, part 2](images/10-services-stop-loop-2.png)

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

Immediately after stopping services, `FUN_00406130` calls `TerminateAllprocess` using Toolhelp snapshots (`CreateToolhelp32Snapshot` / `TerminateProcess`) to kill any remaining processes holding locks on high-value files:

![Toolhelp snapshot loop calling TerminateProcess](images/11-terminate-processes-toolhelp.png)

| Category | Target Processes |
| :--- | :--- |
| **Office & Runtime** | `winword.exe`, `java.exe`, `httpd.exe`, `tomcat6.exe` |
| **Database Engines** | `sqlservr.exe`, `sqlmangr.exe`, `sqlbrowser.exe`, `MsDtSrvr.exe`, `fdlauncher.exe`, `fdhost.exe`, `wxServer.exe`, `wxServerView`, `QuickBooksQBW32.exe`, `QBDBMgr.exe`, `qbupdate.exe`, `QBCFMonitorService.exe`, `QBIDPService.exe`, `axlbridge.exe` |
| **Antivirus / Security** | `RTVscan.exe`, `Defwatch.exe`, `360se.exe`, `360doctor.exe`, `wdswfsafe.exe`, `ZhuDongFangYu.exe`, `GDscan.exe` |
| **Other Server Tools** | `RAgui.exe`, `supervise.exe`, `Culture.exe` |

### 8. Destroying Backups & Recovery Options

With processes out of the way, the malware executes a three-pass loop to wipe Volume Shadow Copies, disable Windows recovery, delete system-state backups, and empty the Recycle Bin. (At least it cleans up its own trash—better manners than most of us have for our bedrooms.)

![Recovery-killing commands and EmptyRecycleBin](images/12-shadow-copy-recovery-commands.png)

The recovery-killing commands visible in the binary are:

* `vssadmin.exe Delete Shadows /All /Quiet`
* `bcdedit.exe /set {default} recoveryenabled no` *(label truncated in Ghidra decompiler view)*
* `bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures` *(label truncated in Ghidra decompiler view)*
* `wbadmin DELETE SYSTEMSTATEBACKUP` *(two variants)*
* `wmic.exe SHADOWCOPY /nointeractive`

It also toggles **`EnableLinkedConnections`** in the registry. When enabled on Windows, this allows an elevated administrative process to see mapped SMB network drives from the standard user's logon session—ensuring network shares don't escape encryption.

### 9. System Path Exclusions

Before starting encryption, the malware resolves core Windows known folder paths (user profile, ProgramData, system directories) so it can avoid encrypting critical OS files that would brick the machine before the victim can read the ransom note.

![Known folder paths the malware resolves](images/13-system-paths.png)

### 10. Drive Enumeration & Hybrid Encryption

From there, the malware enters an infinite loop (re-scanning every 60 seconds via `Sleep(60000)` to catch newly mounted USB or network drives). It enumerates volumes using `FindFirstVolumeW`, feeds discovered drives into `EncryptFiles`, duplicates the cryptographic key per file, encrypts the contents using **RSA + AES**, and renames the file.

![Drive enumeration with FindFirstVolumeW](images/08-drive-enumeration-findfirstvolume.png)

![GetDrivers feeding EncryptFiles](images/14-getdrivers-encryptfiles.png)

![EncryptFile duplicating the key and renaming the file](images/15-encryptfile.png)

*Note: Static analysis revealed no obvious cryptographic implementation flaws or key-generation bugs to exploit for free decryption—prevention and offline backups remain the only reliable defense.*

### 11. Network Share & Subnet Scanning

In parallel with local drives, the malware sweeps the local subnet and enumerates reachable SMB shares (`ScanSubnetAndEnumShare`), passing discovered network paths straight into the same `EncryptFiles` pipeline.

![ScanSubnetAndEnumShare feeding EncryptFiles](images/16-subnet-enum-share-encrypt.png)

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

## Defender Takeaways

* **Monitor Recovery Sabotage:** Alert on rapid sequences of `vssadmin.exe`, `bcdedit.exe`, `wbadmin.exe`, and `wmic.exe shadowcopy` spawned from non-administrative or unexpected parent processes.
* **Watch Elevation & UAC Tampering:** Flag unexpected usage of the `Elevation:Administrator!new:` COM moniker alongside modifications to `EnableLUA`, `ConsentPromptBehaviorAdmin`, or `EnableLinkedConnections`.
* **Hunt the Mutex & Marker Key:** Check endpoints for the `{8761ABBD-7F85-42EE-B272-A76179687C63}` mutex and `HKCU\SOFTWARE\MDSLK`.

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

The ransom note itself is standard double-extortion boilerplate—it looks like the developer spent all their brainpower on the C++ code and none on the spell-checker.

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

*See you on the next teardown. — Omar*
