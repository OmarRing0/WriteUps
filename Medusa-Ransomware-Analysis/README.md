# Medusa ransomware analysis

Imagine you're having a peaceful evening, just going out to get some groceries perhaps or just saving the planet if you were me. You go back home, you try to open the door, but it seems like the keys are not working. You try all the keys and still not working, then you spot a paper on the door saying, "contact me, I changed your lock." That's what we are dealing with.

The classic scary ransomware, oh, yeah, that's actually a very fancy term. To call, uh, a thief.

Yeah, now I have enough confidence to insult ransomwares and the virus creators, because, um, officially they're Hunter now.

So, first of all, how does the code work?

First of all, it was not really encrypted or backed, so it was relatively pretty easy to go, uh, and analyze it statically. So I jumped to Ghidra right away.

And from the first look at the strings, we see some stuff like looker and looked, so even if we didn't know this is, uh, a ransomware, just by looking at strings we can take a very easy guess.

The code was not really straightforward, but at least it wasn't scattered, um, too much, so it wasn't really that tough of a job to dive in.

## Code flow

### Single instance check

First of all, the code checks if the program or this ransomware has already run before or not. It checks if the instance was running before or not. And if it was running before, then it immediately terminates.

![IsInstanceAlreadyRunning and the GUID mutex name](images/01-isinstancealreadyrunning-mutex.png)

If it wasn't, as we all know, the classic thing malware does, which is it needs permissions, so first of all, it checks its permission, and if it was elevated or not.

![IsProcessElevated reading the token elevation](images/02-isprocesselevated.png)

Then it uses the elevation administer new, uh, uh, elevation bypass (`Elevation:Administrator!new:`). So it just passes, runs, like in Windows, to elevate this current process.

![Elevation through the COM moniker and CoGetObject](images/03-uac-elevation-cogetobject.png)

### UAC prompt

So now, after elevation, naturally, the user pops up to them the UAC, uh, screen, so the ransomware does not want to give you the option to see it because you might not accept it. So it immediately disables that pop-up by going to registry keys and editing it, and editing the UAC, so you can freely see it. I mean, the prompt admin UAC.

![RemovePOPup editing the UAC registry values](images/04-removepopup-disable-uac.png)

> **Note:** `EnableLUA = 0` turns off UAC entirely, not just the prompt, and it only takes effect after a reboot.

### Admin check and marker key

Then afterwards, it checks if this was succeeded. It lets it call you an admin if it didn't call you an admin user.

![Admin or user label selection](images/05-admin-user-check.png)

Then it creates an admin registry key, called MDSLK. This is not a standard thing. These, uh, are well known that, uh, need those, uh, looker used.

![RegKeyCreate writing the MDSLK key](images/06-regkeycreate-mdslk.png)

### Crypto setup

Then we start initializing the crypto, but why are we initializing the crypto? Because in Windows, you can't use crypto right away. You need to initialize it or restart the engine, think of it like a car engine or something like this, that you need to, uh, warm up or deal with so you can use it later.

![CoInitializeEx and CoInitializeSecurity setup](images/07-coinitialize-crypto.png)

And we definitely, as malware analysts, we don't care about that part of the code. I'm not here, uh, to do a 7 AM lecture. I mean, if I'm here to do it, I'm the last person on Earth because I don't ca- I don't think I've ever attended a 7 AM lecture. Unless I was sleeping, for sure.

Anyway, so after we do this, we, uh, after doing this, we erase the key we used to create this. So the user cannot, or malware analysis cannot really, uh, steal it.

Then we let's see a URL setup. Now, of course, this is not some, uh, ad in the middle of the code. This is probably a setup for sure.

Then we see also it is storing some, uh, static data as it was there, which is some programs like Office and Chat. Um. Of course, uh, maybe this is the only common factor between ransomware and IT. They sometimes forget about the programs. Anyways.

### Persistence

Then, interestingly enough, we see that the program uses a persistence code. What is it doing actually? Well, it's almost like it got Alzheimer's, so it needs to tell the program or the Windows to repeat this task every single day with a necessary timer for some reason. It must be a tactic to stay in the system. If it was removed, like you just removed it, it comes back. Also, I imagine this could be, even if you pay them and they unencrypt your data, they could just relaunch again and you might have to deal with them again. And of course, this would happen. You are not dealing with some messiah, you are just dealing with thieves.

### Services

Then remember the very lame IT joke I used in the list of programs. Later on, the program uses the code that just stops all of these Windows services. So I assume it's just trying to stop any support for this Windows, I mean for this device, so there is no way out. And if you sing that song today, I mean, if you think that was the worst thing today, actually not.

![Service stop loop, part 1](images/09-services-stop-loop-1.png)

![Service stop loop, part 2](images/10-services-stop-loop-2.png)

Stopping these services terminates their associated background executables:

| Vendor / product | Service (executable) |
| :--- | :--- |
| Microsoft SQL Server | `sqlservr.exe` (sqlservr), `SQLAGENT.EXE` (sqlagent), `sqlbrowser.exe` (sqlbrowser), `sqlwriter.exe` (sqlwriter), `msmdsrv.exe` (msmdsrv), `sqladhlp.exe` (sqladhlp / SQLADHLP) |
| SAP / Sybase SQL Anywhere | `dbsrv12.exe` (dbsrv12), `dbeng8.exe` (dbeng8) |
| Symantec / Norton Antivirus | `DefWatch.exe` (DefWatch), `Rtvscan.exe` (RTVscan), `ccSvcHst.exe` (ccEvtMgr, ccSetMgr), `SavRoam.exe` (SavRoam) |
| Qihoo 360 Antivirus | `ZhuDongFangYu.exe` (zhudongfangyu) |
| Intuit QuickBooks | `QBIDPService.exe` (QBIDPService), `QBCFMonitorService.exe` (QBCFMonitorService), `QBDBMgrN.exe` (Intuit.QuickBooks.FCS) |
| VMware | `vmware-usbarbitrator64.exe` (vmware-usbarbitator64), `vmware-converter.exe` (vmware-converter) |
| Web / Java wrappers | `tomcat6.exe` (tomcat6), `wrapper.exe` (wrapper), `Culserver.exe` (Culserver) |

### Processes

So after this, the malware manages to terminate all running processes.

![Toolhelp snapshot loop calling TerminateProcess](images/11-terminate-processes-toolhelp.png)

Right after the service loop, `FUN_00406130` calls `TerminateAllprocess` on this exact list of executables:

| Category | Target processes |
| :--- | :--- |
| Office & Runtime | `winword.exe`, `java.exe`, `httpd.exe`, `tomcat6.exe` |
| Database engines | `sqlservr.exe`, `sqlmangr.exe`, `sqlbrowser.exe`, `MsDtSrvr.exe`, `fdlauncher.exe`, `fdhost.exe`, `wxServer.exe`, `wxServerView`, `QuickBooksQBW32.exe`, `QBDBMgr.exe`, `qbupdate.exe`, `QBCFMonitorService.exe`, `QBIDPService.exe`, `axlbridge.exe` |
| Antivirus / security | `RTVscan.exe`, `Defwatch.exe`, `360se.exe`, `360doctor.exe`, `wdswfsafe.exe`, `ZhuDongFangYu.exe`, `GDscan.exe` |
| Other server tools | `RAgui.exe`, `supervise.exe`, `Culture.exe` |

So I don't know at this point, we're just trying to empty the PC to use it for its own purposes or what, like you are not leaving it to anyone. Wow. What a lame sense of humor, Omar.

### Backups

Anyways, and after terminating all the processes, ransomware cannot be tricked very easily, because usually you have snapshots or system backups, and you don't imagine how much this makes the ransomware a surprise. So this one takes a perfect measure and decides to delete all backups or whatever you got. And not only that, it does something I don't even do in my room, which is emptying the recycle bin. Good job, ransomware. Your mom raised you well.

![Recovery-killing commands and EmptyRecycleBin](images/12-shadow-copy-recovery-commands.png)

The commands it runs are visible in the strings:

- `vssadmin.exe /Delete Shadows /All`
- `bcdedit.exe /set {default} recov…` (the label is truncated in Ghidra)
- `bcdedit.exe /set {default} boots…` (the label is truncated in Ghidra)
- `wbadmin DELETE SYSTEMSTATEBACKUP` (two variants)
- `wmic.exe SHADOWCOPY /nointeractive`

Then it checks if there are any linked connections. If there is an enabled linked connection, it will disable it. If there is none, it will enable it, maybe for later use.

### Paths

Then it decides to get where the system files are, so it knows where exactly the user profile is, where the program data is, where the system is. I assume it wants to know what it shouldn't mess up with, so it doesn't really mess up the Windows instead of just encrypting.

![Known folder paths the malware resolves](images/13-system-paths.png)

### Encryption

And then just more compiler plot, and then it manages to encrypt your files. I don't think you would really care about the encryption now. The encryption is done. I looked into it, and if there are any glitches or something we can work on, I didn't find them. Just a straight encryption, and nothing you can do about it but avoidance.

![Drive enumeration with FindFirstVolumeW](images/08-drive-enumeration-findfirstvolume.png)

![GetDrivers feeding EncryptFiles](images/14-getdrivers-encryptfiles.png)

![EncryptFile duplicating the key and renaming the file](images/15-encryptfile.png)

### Network shares

Then it checks if there is subnet or enum share, and if there is, it will also encrypt some.

![ScanSubnetAndEnumShare feeding EncryptFiles](images/16-subnet-enum-share-encrypt.png)

And then after this, I don't think there is any left thing to do for the malware except just exploding your PC.

And this is how we discovered today the Medusa ransomware. Also, we managed to find the emails and onion website it uses, and the message, which is kinda lame tbh. It looks like the dev used all his brain power on code. Anyways, here is the Yara rule. We got tons of things we can work on, anyways.

## Indicators of compromise

| Indicator | Type | Notes |
| :--- | :--- | :--- |
| `http://gvlay6u4g53rxdi5.onion/` | Onion site | Found as a string at `0x00496e20` |
| `unlockmeplease@protonmail.com` | Email | Contact address from the ransom note |
| `unlockmeplease@airmail.cc` | Email | Contact address from the ransom note |
| `{8761ABBD-7F85-42EE-B272-A761796…}` | Mutex GUID | Single-instance check. The label is truncated in Ghidra |
| `HKCU\SOFTWARE\MDSLK` (value `Self`) | Registry | Marker key the malware creates |
| `HKLM\SOFTWARE\Microsoft\Windows\Curre…` (`EnableLUA`, `ConsentPromptBehaviorAdmin`) | Registry | UAC values set to disable the prompt. The path is truncated in Ghidra |

<!-- YARA rule: not in the draft. Paste it and it goes here. -->

## Ransom note

<details>
<summary>Ransom note text</summary>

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

Anyways, see you next time. Omar
