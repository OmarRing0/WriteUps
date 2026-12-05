# \# Kowfsun's Custom packed crackme

# 

# https://crackmes.one/crackme/699e9639c2d74fe054b1c372

# | Field | Value |

# |---|---|

# | Author | Kowfsun |

# | Language | C/C++ |

# | Platform | Windows |

# | Arch | x86-64 |

# | Difficulty | 4.0 |

# | Quality | 5.0 |

# | Size | 123.96 KB |

# | Uploaded | 2026-02-25 06:27 |

# | Downloads | 609 |

# | Writeups | 1 |

# | Comments | 1 |

# | Tools | x64dbg, ScyllaHide, PE-bear, Ghidra, Python |

# 

# \---

# 

# If life isn't already rough on you enough, try tackling a crackme with Anti-debugging, Debugger/tool window detection, String / data encryption, AES (encryption), Packer MPRESS, Crypto / hash algorithm, AES (crypto) and Code virtualization / VM, if you are not smart enough.

# 

# Certified method: you will jump out of the window, or become a cool guy like me, which is the hardest statistic here.

# 

# Anyways, while teens are busy using Claude to reverse engineer a certain game I'm not gonna name, or they're gonna DMCA and take down my GitHub, which isn't my goal... yet.

# 

# Anyways, today let's tackle this crackme.

# 

# > \*\*Disclaimer:\*\* This is for learning. Don't use any of this on stuff that isn't yours.

# 

# \---

# 

# \## Recon

# 

# Upon opening it in PE-bear, I almost thought the bear went blind. My guy detected 0 imports, I had to reload PE-bear 20 times, but apparently the news is true, guys. This means this is definitely packed and takes imports at runtime.

# 

# !\[PE-bear showing no imports](images/01-pe-bear-no-imports.jpg)

# 

# Amazing, let's check strings I guess.

# 

# Oh yes, the classic beautiful `CBCCC"DCCCmCBCCC`, what a nice word that your first baby would say.

# 

# !\[Strings view with CBCCC"DCCCmCBCCC](images/02-strings-cbccc.jpg)

# 

# \---

# 

# \## Running it

# 

# Time for my unbeloved x64dbg, but today it will definitely be my beloved.

# 

# OK let's run it.

# 

# ehhhh

# 

# When it comes to making my day hard, anti-debuggers are going for that number one spot, having a tough fight with Ahly's losing streak. So I personally have a fear of anti-debuggers jumping me while I sleep, so I always keep ScyllaHide options very aggressive. And for some reason VMProtect always got my back, but looks like this time he wasn't there.

# 

# !\[ScyllaHide aggressive VMProtect profile](images/03-scyllahide-vmprotect-profile.jpg)

# 

# The exe showed this message.

# 

# hmmmmm

# 

# !\[Packer message about NtQueryInformationProcess](images/04-packer-dsh-message.jpg)

# 

# I realized this must be the packer checking the `NtQueryInformationProcess` API, which this ScyllaHide mode will empty with NOPs, and boom, it rejects to run.

# 

# So let's disable ScyllaHide.

# 

# Crashes right away.

# 

# So sir Omar, what do we do?

# 

# Calm down boy. We will do a light ScyllaHide.

# 

# Just a basic PEB hiding, like the `fs 0x60 + 2` for BeingDebugged and stuff like this, but we don't come near other APIs, as it looks like it checks ntdll.

# 

# !\[ScyllaHide light PE-Check profile](images/05-scyllahide-pe-check-profile.jpg)

# 

# OK done, now let's test if it runs.

# 

# Yeah, easy, it runs.

# 

# !\[Enter key prompt running under x64dbg](images/06-enter-key-running.jpg)

# 

# \---

# 

# \## Anti-breakpoints (the fun part)

# 

# Now let's run the classic packer stuff: put a breakpoint on VirtualProtect, VirtualAlloc and GetProcAddress, to see where a new memory place or a section is being edited, its permissions getting ready for unpacking. And to my surprise: no, it didn't work actually. It crashed.

# 

# OK, hardware breakpoints.

# 

# Also crashed.

# 

# Story short, this exe also has anti-breakpoint checks. I'm not gonna go through how many functions and stuff I tried so I don't lose aura, but this is a lesson for you to realize this is literally a process of reverse engineering: trial and 100X error.

# 

# An interesting idea came to me. Since this prints "Enter key", it reads input and, more importantly, it outputs also. So placing a BP on ReadFile might do me a favor, but it also crashed the app.

# 

# What about WriteFile?

# 

# Interestingly enough, no issues at first.

# 

# And this is all a reverse engineer needs: a tiny pocket of air and it is over.

# 

# We are at it currently as a breakpoint, and upon checking the call stack:

# 

# !\[x64dbg CPU stopped on WriteFile](images/07-writefile-cpu-jmp.jpg)

# 

# !\[Call stack showing WriteFile called from 0x401067](images/08-writefile-call-stack.jpg)

# 

# A new memory section at `0x400000` is unlocked and WriteFile is called at it.

# 

# Certainly not the unpacked exe, right? Must be memory police or whatever.

# 

# Now let's check it.

# 

# !\[Memory map with the dump option](images/09-memory-map-dump.jpg)

# 

# Here's the disassembly at `0x401000`:

# 

# ```asm

# 0000000000401000        | 48:83EC 20                    | sub rsp,20                                              |

# 0000000000401004        | 48:C7C1 F5FFFFFF              | mov rcx,FFFFFFFFFFFFFFF5                                |

# 000000000040100B        | FF15 57200000                 | call qword ptr ds:\[<\&GetStdHandle>]                     |

# 0000000000401011        | 48:83C4 20                    | add rsp,20                                              |

# ```

# 

# <details>

# <summary>Full disassembly of 0x401000</summary>

# 

# ```asm

# 0000000000401000        | 48:83EC 20                    | sub rsp,20                                              |

# 0000000000401004        | 48:C7C1 F5FFFFFF              | mov rcx,FFFFFFFFFFFFFFF5                                |

# 000000000040100B        | FF15 57200000                 | call qword ptr ds:\[<\&GetStdHandle>]                     |

# 0000000000401011        | 48:83C4 20                    | add rsp,20                                              |

# 0000000000401015        | 48:8905 CA100000              | mov qword ptr ds:\[4020E6],rax                           |

# 000000000040101C        | 48:83EC 20                    | sub rsp,20                                              |

# 0000000000401020        | 48:C7C1 F6FFFFFF              | mov rcx,FFFFFFFFFFFFFFF6                                |

# 0000000000401027        | FF15 3B200000                 | call qword ptr ds:\[<\&GetStdHandle>]                     |

# 000000000040102D        | 48:83C4 20                    | add rsp,20                                              |

# 0000000000401031        | 48:8905 A6100000              | mov qword ptr ds:\[4020DE],rax                           |

# 0000000000401038        | 48:83EC 30                    | sub rsp,30                                              |

# 000000000040103C        | 48:8B0D A3100000              | mov rcx,qword ptr ds:\[4020E6]                           |

# 0000000000401043        | 48:C7C2 00204000              | mov rdx,402000                                          |

# 000000000040104A        | 49:C7C0 0B000000              | mov r8,B                                                | 0B:'\\v'

# 0000000000401051        | 49:C7C1 D6204000              | mov r9,4020D6                                           |

# 0000000000401058        | 48:C74424 20 00000000         | mov qword ptr ss:\[rsp+20],0                             |

# 0000000000401061        | FF15 11200000                 | call qword ptr ds:\[<\&WriteFile>]                        |

# 0000000000401067        | 48:83C4 30                    | add rsp,30                                              |

# 000000000040106B        | 48:83EC 30                    | sub rsp,30                                              |

# 000000000040106F        | 48:8B0D 68100000              | mov rcx,qword ptr ds:\[4020DE]                           |

# 0000000000401076        | 48:C7C2 45204000              | mov rdx,402045                                          |

# 000000000040107D        | 49:C7C0 80000000              | mov r8,80                                               |

# 0000000000401084        | 49:C7C1 CE204000              | mov r9,4020CE                                           |

# 000000000040108B        | 48:C74424 20 00000000         | mov qword ptr ss:\[rsp+20],0                             |

# 0000000000401094        | FF15 D61F0000                 | call qword ptr ds:\[<\&ReadFile>]                         |

# 000000000040109A        | 48:83C4 30                    | add rsp,30                                              |

# 000000000040109E        | 48:8B05 29100000              | mov rax,qword ptr ds:\[4020CE]                           |

# 00000000004010A5        | 48:3D 80000000                | cmp rax,80                                              |

# 00000000004010AB        | 73 07                         | jae 4010B4                                              |

# 00000000004010AD        | C680 45204000 00              | mov byte ptr ds:\[rax+402045],0                          |

# 00000000004010B4        | 48:8B0D 13100000              | mov rcx,qword ptr ds:\[4020CE]                           |

# 00000000004010BB        | 48:85C9                       | test rcx,rcx                                            |

# 00000000004010BE        | 74 22                         | je 4010E2                                               |

# 00000000004010C0        | 4C:8D91 44204000              | lea r10,qword ptr ds:\[rcx+402044]                       |

# 00000000004010C7        | 41:8A02                       | mov al,byte ptr ds:\[r10]                                |

# 00000000004010CA        | 3C 0A                         | cmp al,A                                                | 0A:'\\n'

# 00000000004010CC        | 74 06                         | je 4010D4                                               |

# 00000000004010CE        | 3C 0D                         | cmp al,D                                                | 0D:'\\r'

# 00000000004010D0        | 74 02                         | je 4010D4                                               |

# 00000000004010D2        | EB 0E                         | jmp 4010E2                                              |

# 00000000004010D4        | 41:C602 00                    | mov byte ptr ds:\[r10],0                                 |

# 00000000004010D8        | 48:FFC9                       | dec rcx                                                 |

# 00000000004010DB        | 74 05                         | je 4010E2                                               |

# 00000000004010DD        | 49:FFCA                       | dec r10                                                 |

# 00000000004010E0        | EB E5                         | jmp 4010C7                                              |

# 00000000004010E2        | 48:890D DD0F0000              | mov qword ptr ds:\[4020C6],rcx                           |

# 00000000004010E9        | E8 96000000                   | call 401184                                             |

# 00000000004010EE        | 85C0                          | test eax,eax                                            |

# 00000000004010F0        | 74 35                         | je 401127                                               |

# 00000000004010F2        | 48:83EC 30                    | sub rsp,30                                              |

# 00000000004010F6        | 48:8B0D E90F0000              | mov rcx,qword ptr ds:\[4020E6]                           |

# 00000000004010FD        | 48:C7C2 2B204000              | mov rdx,40202B                                          | 40202B:"\\r\\nCorrect!\\r\\n\\r\\nWrong key.\\r\\n"

# 0000000000401104        | 49:C7C0 0C000000              | mov r8,C                                                | 0C:'\\f'

# 000000000040110B        | 49:C7C1 D6204000              | mov r9,4020D6                                           |

# 0000000000401112        | 48:C74424 20 00000000         | mov qword ptr ss:\[rsp+20],0                             |

# 000000000040111B        | FF15 571F0000                 | call qword ptr ds:\[<\&WriteFile>]                        |

# 0000000000401121        | 48:83C4 30                    | add rsp,30                                              |

# 0000000000401125        | EB 33                         | jmp 40115A                                              |

# 0000000000401127        | 48:83EC 30                    | sub rsp,30                                              |

# 000000000040112B        | 48:8B0D B40F0000              | mov rcx,qword ptr ds:\[4020E6]                           |

# 0000000000401132        | 48:C7C2 37204000              | mov rdx,402037                                          | 402037:"\\r\\nWrong key.\\r\\n"

# 0000000000401139        | 49:C7C0 0E000000              | mov r8,E                                                |

# 0000000000401140        | 49:C7C1 D6204000              | mov r9,4020D6                                           |

# 0000000000401147        | 48:C74424 20 00000000         | mov qword ptr ss:\[rsp+20],0                             |

# 0000000000401150        | FF15 221F0000                 | call qword ptr ds:\[<\&WriteFile>]                        |

# 0000000000401156        | 48:83C4 30                    | add rsp,30                                              |

# 000000000040115A        | 48:83EC 20                    | sub rsp,20                                              |

# 000000000040115E        | 48:C7C1 00000000              | mov rcx,0                                               |

# 0000000000401165        | FF15 F51E0000                 | call qword ptr ds:\[<\&FatalExit>]                        |

# 000000000040116B        | 48:83C4 20                    | add rsp,20                                              |

# 000000000040116F        | B8 01000000                   | mov eax,1                                               |

# 0000000000401174        | C3                            | ret                                                     |

# 0000000000401175        | 31C0                          | xor eax,eax                                             |

# 0000000000401177        | C3                            | ret                                                     |

# 0000000000401178        | 31C0                          | xor eax,eax                                             |

# 000000000040117A        | C3                            | ret                                                     |

# 000000000040117B        | 31C0                          | xor eax,eax                                             |

# 000000000040117D        | C3                            | ret                                                     |

# 000000000040117E        | 31C0                          | xor eax,eax                                             |

# 0000000000401180        | C3                            | ret                                                     |

# 0000000000401181        | 31C0                          | xor eax,eax                                             |

# 0000000000401183        | C3                            | ret                                                     |

# ```

# 

# </details>

# 

# Oh my days, we found it.

# 

# As unpacked as it gets.

# 

# ```asm

# 00000000004010E9        | E8 96000000                   | call 401184                                             |

# ```

# 

# Is clearly the password checker.

# 

# Let's check Mr. Detective.

# 

# ```asm

# 0000000000401184        | C705 640F0000 01000000        | mov dword ptr ds:\[4020F2],1                             |

# 000000000040118E        | C705 560F0000 00000000        | mov dword ptr ds:\[4020EE],0                             |

# 0000000000401198        | 8B05 500F0000                 | mov eax,dword ptr ds:\[4020EE]                           |

# 000000000040119E        | 83F8 00                       | cmp eax,0                                               |

# 00000000004011A1        | 74 2E                         | je 4011D1                                               |

# 00000000004011A3        | 83F8 01                       | cmp eax,1                                               |

# 00000000004011A6        | 74 59                         | je 401201                                               |

# ```

# 

# <details>

# <summary>Full disassembly of FUN\_00401184</summary>

# 

# ```asm

# 0000000000401184        | C705 640F0000 01000000        | mov dword ptr ds:\[4020F2],1                             |

# 000000000040118E        | C705 560F0000 00000000        | mov dword ptr ds:\[4020EE],0                             |

# 0000000000401198        | 8B05 500F0000                 | mov eax,dword ptr ds:\[4020EE]                           |

# 000000000040119E        | 83F8 00                       | cmp eax,0                                               |

# 00000000004011A1        | 74 2E                         | je 4011D1                                               |

# 00000000004011A3        | 83F8 01                       | cmp eax,1                                               |

# 00000000004011A6        | 74 59                         | je 401201                                               |

# 00000000004011A8        | 83F8 02                       | cmp eax,2                                               |

# 00000000004011AB        | 0F84 94000000                 | je 401245                                               |

# 00000000004011B1        | 83F8 03                       | cmp eax,3                                               |

# 00000000004011B4        | 0F84 05010000                 | je 4012BF                                               |

# 00000000004011BA        | 83F8 04                       | cmp eax,4                                               |

# 00000000004011BD        | 0F84 4D010000                 | je 401310                                               |

# 00000000004011C3        | 83F8 63                       | cmp eax,63                                              | 63:'c'

# 00000000004011C6        | 0F84 C5010000                 | je 401391                                               |

# 00000000004011CC        | E9 C7010000                   | jmp 401398                                              |

# 00000000004011D1        | 48:8B0D EE0E0000              | mov rcx,qword ptr ds:\[4020C6]                           |

# 00000000004011D8        | 48:83F9 10                    | cmp rcx,10                                              |

# 00000000004011DC        | 0F85 B6010000                 | jne 401398                                              |

# 00000000004011E2        | 89C8                          | mov eax,ecx                                             |

# 00000000004011E4        | 0FAFC0                        | imul eax,eax                                            |

# 00000000004011E7        | 83F0 55                       | xor eax,55                                              |

# 00000000004011EA        | 3D 55010000                   | cmp eax,155                                             |

# 00000000004011EF        | 0F85 A3010000                 | jne 401398                                              |

# 00000000004011F5        | C705 EF0E0000 01000000        | mov dword ptr ds:\[4020EE],1                             |

# 00000000004011FF        | EB 97                         | jmp 401198                                              |

# 0000000000401201        | 45:31C0                       | xor r8d,r8d                                             |

# 0000000000401204        | 49:83F8 10                    | cmp r8,10                                               |

# 0000000000401208        | 73 2C                         | jae 401236                                              |

# 000000000040120A        | 41:8A80 45204000              | mov al,byte ptr ds:\[r8+402045]                          |

# 0000000000401211        | 3C 30                         | cmp al,30                                               | 30:'0'

# 0000000000401213        | 72 04                         | jb 401219                                               |

# 0000000000401215        | 3C 39                         | cmp al,39                                               | 39:'9'

# 0000000000401217        | 76 18                         | jbe 401231                                              |

# 0000000000401219        | 3C 41                         | cmp al,41                                               | 41:'A'

# 000000000040121B        | 72 04                         | jb 401221                                               |

# 000000000040121D        | 3C 5A                         | cmp al,5A                                               | 5A:'Z'

# 000000000040121F        | 76 10                         | jbe 401231                                              |

# 0000000000401221        | 3C 61                         | cmp al,61                                               | 61:'a'

# 0000000000401223        | 0F82 6F010000                 | jb 401398                                               |

# 0000000000401229        | 3C 7A                         | cmp al,7A                                               | 7A:'z'

# 000000000040122B        | 0F87 67010000                 | ja 401398                                               |

# 0000000000401231        | 49:FFC0                       | inc r8                                                  |

# 0000000000401234        | EB CE                         | jmp 401204                                              |

# 0000000000401236        | C705 AE0E0000 02000000        | mov dword ptr ds:\[4020EE],2                             |

# 0000000000401240        | E9 53FFFFFF                   | jmp 401198                                              |

# 0000000000401245        | B8 DF9B5713                   | mov eax,13579BDF                                        |

# 000000000040124A        | 45:31C0                       | xor r8d,r8d                                             |

# 000000000040124D        | 45:31C9                       | xor r9d,r9d                                             |

# 0000000000401250        | 49:83F8 10                    | cmp r8,10                                               |

# 0000000000401254        | 73 33                         | jae 401289                                              |

# 0000000000401256        | 41:0FB690 45204000            | movzx edx,byte ptr ds:\[r8+402045]                       |

# 000000000040125E        | 41:01D1                       | add r9d,edx                                             |

# 0000000000401261        | C1C0 05                       | rol eax,5                                               |

# 0000000000401264        | 44:89C1                       | mov ecx,r8d                                             |

# 0000000000401267        | 6BC9 11                       | imul ecx,ecx,11                                         |

# 000000000040126A        | 01CA                          | add edx,ecx                                             |

# 000000000040126C        | 01D0                          | add eax,edx                                             |

# 000000000040126E        | 41:0FB690 45204000            | movzx edx,byte ptr ds:\[r8+402045]                       |

# 0000000000401276        | 6BD2 45                       | imul edx,edx,45                                         |

# 0000000000401279        | 44:01C2                       | add edx,r8d                                             |

# 000000000040127C        | 31D0                          | xor eax,edx                                             |

# 000000000040127E        | 69C0 B179379E                 | imul eax,eax,9E3779B1                                   |

# 0000000000401284        | 49:FFC0                       | inc r8                                                  |

# 0000000000401287        | EB C7                         | jmp 401250                                              |

# 0000000000401289        | 41:81F9 26050000              | cmp r9d,526                                             |

# 0000000000401290        | 0F85 02010000                 | jne 401398                                              |

# 0000000000401296        | 3D 3F290E78                   | cmp eax,780E293F                                        |

# 000000000040129B        | 0F85 F7000000                 | jne 401398                                              |

# 00000000004012A1        | 44:89CA                       | mov edx,r9d                                             |

# 00000000004012A4        | 83E2 0F                       | and edx,F                                               |

# 00000000004012A7        | 83FA 06                       | cmp edx,6                                               |

# 00000000004012AA        | 0F85 E8000000                 | jne 401398                                              |

# 00000000004012B0        | C705 340E0000 03000000        | mov dword ptr ds:\[4020EE],3                             |

# 00000000004012BA        | E9 D9FEFFFF                   | jmp 401198                                              |

# 00000000004012BF        | 45:31C0                       | xor r8d,r8d                                             |

# 00000000004012C2        | 49:83F8 10                    | cmp r8,10                                               |

# 00000000004012C6        | 73 39                         | jae 401301                                              |

# 00000000004012C8        | 41:0FB680 45204000            | movzx eax,byte ptr ds:\[r8+402045]                       |

# 00000000004012D0        | 44:89C1                       | mov ecx,r8d                                             |

# 00000000004012D3        | 6BC9 0D                       | imul ecx,ecx,D                                          |

# 00000000004012D6        | 01C8                          | add eax,ecx                                             |

# 00000000004012D8        | 25 FF000000                   | and eax,FF                                              |

# 00000000004012DD        | 41:0FB690 0B204000            | movzx edx,byte ptr ds:\[r8+40200B]                       |

# 00000000004012E5        | 31D0                          | xor eax,edx                                             |

# 00000000004012E7        | 25 FF000000                   | and eax,FF                                              |

# 00000000004012EC        | 41:0FB690 1B204000            | movzx edx,byte ptr ds:\[r8+40201B]                       |

# 00000000004012F4        | 39D0                          | cmp eax,edx                                             |

# 00000000004012F6        | 0F85 9C000000                 | jne 401398                                              |

# 00000000004012FC        | 49:FFC0                       | inc r8                                                  |

# 00000000004012FF        | EB C1                         | jmp 4012C2                                              |

# 0000000000401301        | C705 E30D0000 04000000        | mov dword ptr ds:\[4020EE],4                             |

# 000000000040130B        | E9 88FEFFFF                   | jmp 401198                                              |

# 0000000000401310        | 0FB605 350D0000               | movzx eax,byte ptr ds:\[40204C]                          |

# 0000000000401317        | 0FB615 270D0000               | movzx edx,byte ptr ds:\[402045]                          |

# 000000000040131E        | 29D0                          | sub eax,edx                                             |

# 0000000000401320        | 83F8 11                       | cmp eax,11                                              |

# 0000000000401323        | 75 73                         | jne 401398                                              |

# 0000000000401325        | 0FB605 1C0D0000               | movzx eax,byte ptr ds:\[402048]                          |

# 000000000040132C        | 0FB615 1E0D0000               | movzx edx,byte ptr ds:\[402051]                          |

# 0000000000401333        | 01D0                          | add eax,edx                                             |

# 0000000000401335        | 3D CD000000                   | cmp eax,CD                                              |

# 000000000040133A        | 75 5C                         | jne 401398                                              |

# 000000000040133C        | 8A05 0B0D0000                 | mov al,byte ptr ds:\[40204D]                             |

# 0000000000401342        | 3A05 010D0000                 | cmp al,byte ptr ds:\[402049]                             |

# 0000000000401348        | 75 4E                         | jne 401398                                              |

# 000000000040134A        | 8A05 000D0000                 | mov al,byte ptr ds:\[402050]                             |

# 0000000000401350        | 3A05 F80C0000                 | cmp al,byte ptr ds:\[40204E]                             |

# 0000000000401356        | 75 40                         | jne 401398                                              |

# 0000000000401358        | 0FB605 E80C0000               | movzx eax,byte ptr ds:\[402047]                          |

# 000000000040135F        | 0FB615 EC0C0000               | movzx edx,byte ptr ds:\[402052]                          |

# 0000000000401366        | 31D0                          | xor eax,edx                                             |

# 0000000000401368        | 83F8 2A                       | cmp eax,2A                                              | 2A:'\*'

# 000000000040136B        | 75 2B                         | jne 401398                                              |

# 000000000040136D        | 0FB605 D10C0000               | movzx eax,byte ptr ds:\[402045]                          |

# 0000000000401374        | 0FB615 D90C0000               | movzx edx,byte ptr ds:\[402054]                          |

# 000000000040137B        | 01D0                          | add eax,edx                                             |

# 000000000040137D        | 83F8 78                       | cmp eax,78                                              | 78:'x'

# 0000000000401380        | 75 16                         | jne 401398                                              |

# 0000000000401382        | C705 620D0000 63000000        | mov dword ptr ds:\[4020EE],63                            | 63:'c'

# 000000000040138C        | E9 07FEFFFF                   | jmp 401198                                              |

# 0000000000401391        | 8B05 5B0D0000                 | mov eax,dword ptr ds:\[4020F2]                           |

# 0000000000401397        | C3                            | ret                                                     |

# 0000000000401398        | C705 500D0000 00000000        | mov dword ptr ds:\[4020F2],0                             |

# 00000000004013A2        | 31C0                          | xor eax,eax                                             |

# 00000000004013A4        | C3                            | ret                                                     |

# ```

# 

# </details>

# 

# Oh yeah, I ain't reading all that.

# 

# But Omar-

# 

# Shut up, I am not.

# 

# I am sure you skipped it too, you little sneaky reverse engineer.

# 

# So what are we doing?

# 

# Time for static analysis.

# 

# My favourite part of the day.

# 

# OK, not always, but sometimes.

# 

# Now let's export this memory.

# 

# Damn, I wish I could export some memories too.

# 

# Definitely talking about reverse engineering.

# 

# Oh yes, I also tried dumping it, but it wasn't the ideal method for static analysis, despite getting a clear imports.

# 

# Anyways.

# 

# After making Ghidra deal with its shit:

# 

# !\[Decompile of FUN\_00401184 in Ghidra](images/10-ghidra-fun-00401184.jpg)

# 

# <details>

# <summary>Full Ghidra decompile of FUN\_00401184</summary>

# 

# ```c

# undefined4 FUN\_00401184(void)

# 

# {

# &#x20; uint Total;

# &#x20; ulonglong index;

# &#x20; int operation;

# &#x20; byte InputIteration;

# 

# &#x20; Condition1 = 1;

# &#x20; Condition1 = 0;

# &#x20; while( true ) {

# &#x20;   while( true ) {

# &#x20;     while( true ) {

# &#x20;       while( true ) {

# &#x20;         while (Condition1 == 0) {

# &#x20;           if (length != 16) {

# &#x20;             Condition1 = 0;

# &#x20;             return 0;

# &#x20;           }

# &#x20;           Condition1 = 1;

# &#x20;         }

# &#x20;         if (Condition1 != 1) break;

# &#x20;         for (index = 0; index < 16; index = index + 1) {

# &#x20;           InputIteration = (\&UserInput)\[index];

# &#x20;           if (((InputIteration < 48) || (57 < InputIteration)) \&\&

# &#x20;              ((InputIteration < 65 || (90 < InputIteration)))) {

# &#x20;             if (InputIteration < 97) {

# &#x20;               Condition1 = 0;

# &#x20;               return 0;

# &#x20;             }

# &#x20;             if (122 < InputIteration) {

# &#x20;               Condition1 = 0;

# &#x20;               return 0;

# &#x20;             }

# &#x20;           }

# &#x20;         }

# &#x20;         Condition1 = 2;

# &#x20;       }

# &#x20;       if (Condition1 != 2) break;

# &#x20;       Total = 324508639;

# &#x20;       operation = 0;

# &#x20;       for (index = 0; index < 16; index = index + 1) {

# &#x20;         operation = operation + (uint)(\&UserInput)\[index];

# &#x20;         Total = ((Total << 5 | Total >> 27) + (uint)(\&UserInput)\[index] + (int)index \* 17 ^

# &#x20;                 (uint)(\&UserInput)\[index] \* 0x45 + (int)index) \* -0x61c8864f;

# &#x20;       }

# &#x20;       if (operation != 1318) {

# &#x20;         Condition1 = 0;

# &#x20;         return 0;

# &#x20;       }

# &#x20;       if (Total != 2014193983) {

# &#x20;         Condition1 = 0;

# &#x20;         return 0;

# &#x20;       }

# &#x20;       Condition1 = 3;

# &#x20;     }

# &#x20;     if (Condition1 != 3) break;

# &#x20;     for (index = 0; index < 16; index = index + 1) {

# &#x20;       if (((uint)(\&UserInput)\[index] + (int)index \* 13 \& 255 ^ (uint)(byte)(\&DAT\_0040200b)\[index])

# &#x20;           != (uint)(byte)(\&DAT\_0040201b)\[index]) {

# &#x20;         Condition1 = 0;

# &#x20;         return 0;

# &#x20;       }

# &#x20;     }

# &#x20;     Condition1 = 4;

# &#x20;   }

# &#x20;   if (Condition1 != 4) {

# &#x20;     if (Condition1 != 99) {

# &#x20;       Condition1 = 0;

# &#x20;       return 0;

# &#x20;     }

# &#x20;     return 1;

# &#x20;   }

# &#x20;   if ((uint)DAT\_0040204c - (uint)UserInput != 17) {

# &#x20;     Condition1 = 0;

# &#x20;     return 0;

# &#x20;   }

# &#x20;   if ((uint)DAT\_00402048 + (uint)DAT\_00402051 != 205) {

# &#x20;     Condition1 = 0;

# &#x20;     return 0;

# &#x20;   }

# &#x20;   if (DAT\_0040204d != DAT\_00402049) break;

# &#x20;   if (DAT\_00402050 != DAT\_0040204e) {

# &#x20;     Condition1 = 0;

# &#x20;     return 0;

# &#x20;   }

# &#x20;   if ((DAT\_00402047 ^ DAT\_00402052) != 42) {

# &#x20;     Condition1 = 0;

# &#x20;     return 0;

# &#x20;   }

# &#x20;   if ((uint)UserInput + (uint)DAT\_00402054 != 120) {

# &#x20;     Condition1 = 0;

# &#x20;     return 0;

# &#x20;   }

# &#x20;   Condition1 = 99;

# &#x20; }

# &#x20; Condition1 = 0;

# &#x20; return 0;

# }

# ```

# 

# </details>

# 

# You might ask yourself, "Omar, what version of Ghidra did you get that writes these beautiful variable names?"

# 

# Shut up rookie, I edited for sure.

# 

# So what is FUN\_00401184 actually doing?

# 

# Checks if length == 16. If your key isn't 16 characters, instant return 0. Otherwise Condition1 moves to 1.

# 

# Loops from 0 to 15 through UserInput and checks the ASCII numbers. Every character has to be 0-9 (48-57), A-Z (65-90), or a-z (97-122). Any symbols or weird characters and it's over for you, bro. Moves Condition1 to 2.

# 

# Starts Total at 324508639 (0x13579bdf) and operation at 0, then loops through all 16 chars:

# 

# Operation just adds up the ASCII value of every character, and at the end it has to equal 1318.

# 

# Total bit-shifts left by 5 (`Total << 5 | Total >> 27`), adds the char and index \* 17, xors it with char \* 0x45 + index, and multiplies by -0x61c8864f. At the end Total has to equal 2014193983.

# 

# If both match, Condition1 becomes 3.

# 

# The loop we actually care about. For each index from 0 to 15, it takes UserInput\[index], adds index \* 13, masks it to 1 byte (\& 255), xors it with the byte at DAT\_0040200b\[index], and checks if it equals DAT\_0040201b\[index].

# Since every single character is checked on its own here with basic addition and xor, this loop locks in one exact 16-character string.

# Those raw DAT\_004020xx variables are just specific indexes of UserInput (0x00402045) that Ghidra didn't group into an array yet:

# 

# `UserInput\[7] - UserInput\[0] == 17`

# 

# `UserInput\[3] + UserInput\[12] == 205`

# 

# `UserInput\[8] == UserInput\[4]`

# 

# `UserInput\[11] == UserInput\[9]`

# 

# `(UserInput\[2] ^ UserInput\[13]) == 42`

# 

# `UserInput\[0] + UserInput\[15] == 120`

# 

# Since stage 3 already forces one unique 16-character answer, we don't even need stage 4 (or stage 2) to brute-force anything. Inverting stage 3 gives us the exact key and automatically passes every other check, setting Condition1 = 99 and returning 1.

# 

# So all we need is to grab the 16 bytes at `0x0040200b` and the 16 bytes at `0x0040201b` from Ghidra's bytes view, reverse the math from stage 3 in Python (`((dat\_201b\[i] ^ dat\_200b\[i]) - i \* 13) \& 255`), and we have our key.

# 

# > \*\*Note:\*\* The input has to be exactly 16 characters, and every character has to be alphanumeric (`0-9`, `A-Z`, `a-z`) before any of the math happens. The character sum also has to come out to exactly `1318`.

# 

# Of course I am not gonna wait for you, so I did it myself.

# 

# ```python

# dat\_200b = \[0x3a, 0xc1, 0x17, 0x8e, 0x55, 0x29, 0xb4, 0x6d, 0x90, 0x4f, 0x22, 0xd8, 0x71, 0x0c, 0xae, 0x5b]

# dat\_201b = \[0x7c, 0xba, 0x7d, 0x1c, 0x3f, 0x51, 0x77, 0xdf, 0x0e, 0xe3, 0xd7, 0x1e, 0x8f, 0x2f, 0xa1, 0xae]

# ```

# 

# Now time for Python script:

# 

# ```python

# dat\_200b = \[0x3a, 0xc1, 0x17, 0x8e, 0x55, 0x29, 0xb4, 0x6d, 0x90, 0x4f, 0x22, 0xd8, 0x71, 0x0c, 0xae, 0x5b]

# dat\_201b = \[0x7c, 0xba, 0x7d, 0x1c, 0x3f, 0x51, 0x77, 0xdf, 0x0e, 0xe3, 0xd7, 0x1e, 0x8f, 0x2f, 0xa1, 0xae]

# 

# \# 1. Invert the State 3 equation:

# \#    ((UserInput\[index] + index \* 13) \& 255) ^ dat\_200b\[index] == dat\_201b\[index]

# key\_bytes = \[

# &#x20;   ((dat\_201b\[index] ^ dat\_200b\[index]) - index \* 13) \& 0xFF

# &#x20;   for index in range(16)

# ]

# 

# \# 2. Verify against your State 0, State 1, and State 2 constraints

# assert len(key\_bytes) == 16

# assert all((48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) for b in key\_bytes)

# 

# operation = 0

# Total = 0x13579BDF  # Initial seed from disassembly (0x00401245)

# 

# for index, b in enumerate(key\_bytes):

# &#x20;   operation += b

# &#x20;   rotl5 = ((Total << 5) | (Total >> 27)) \& 0xFFFFFFFF

# &#x20;   Total = (((rotl5 + b + index \* 17) ^ (b \* 0x45 + index)) \* -0x61C8864F) \& 0xFFFFFFFF

# 

# assert operation == 1318

# assert Total == 2014193983

# 

# key = "".join(chr(b) for b in key\_bytes)

# print(f"Valid Key: {key}")

# ```

# 

# But Omar, the code looks AI generated.

# 

# Ehh, it is.

# 

# Oh, actually I meant it is definitely my code, I am for sure not lazy to write a Python script.

# 

# Right.

# 

# Now let's test it. `Valid Key: FnPk67uW67s7bzY2`

# 

# kboooooooooooooooooooooooooom

# 

# We got it right.

# 

# Anyways.

# 

# !\[Correct! with the key](images/11-correct-key.jpg)

# 

# Key: `FnPk67uW67s7bzY2`

# 

# > \*\*Note:\*\* I checked it, and the characters of `FnPk67uW67s7bzY2` add up to exactly 1318, so it passes the sum check.

# 

# Some of you might ask where the Crypto / hash algorithm AES (crypto) is.

# 

# At x64dbg I noticed a DLL loaded, the cryptoprimitive ones.

# 

# So why didn't we dive into it, Omar?

# 

# Listen rookie, if you can avoid something in reverse engineering, just do it.

# 

# You didn't expect me to reverse AES or crypto when I can simply unpack and find the password.

# 

# Anyways, enough with the talking.

# 

# As always, see you once again, Omar ;)

