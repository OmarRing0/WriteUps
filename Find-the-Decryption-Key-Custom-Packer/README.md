<p align="center">
  <img src="images/header-deo-packer.svg" alt="Find the Decryption Key — Custom Packer CrackMe" width="100%" />
</p>

# Find the decryption key | Custom packer, no virtualization

| Field | Value |
| :--- | :--- |
| **Author** | [deo](https://crackmes.one/user/deo) |
| **Link** | [crackmes.one](https://crackmes.one/crackme/69fe6553d7ff92e1214c0061) |
| **Language** | C/C++ |
| **Platform** | Windows (x86-64) |
| **Difficulty** | `4.5` |
| **Quality** | `6.0` |
| **Size** | 2.83 MB |
| **Upload Date** | 2026-05-08 |
| **Labels** | Anti-debugging, Anti-dump, Packer, Self-modifying / runtime decrypt, Anti-disassembly, Junk / garbage bytes |
| **Tools** | x64dbg, ScyllaHide, Scylla x64, PE-bear, Detect It Easy, Python |

> **Description:** To decrypt the flag, you need to find the key. If you find the key, enter it and print the flag; entering the wrong key will result in meaningless output. I would appreciate the key and a detailed description to improve the packer, thank you.

---

> As a very philosophical guy said once:
> One crackme a day does not really keep the doctor away.
> In other words, one crackme a day keeps the doctor not far away.

Today, we will learn a very valuable lesson about how sometimes we have to use brute forcing, and how sometimes the hardest part in reversing is breaking the packer.

So today we dealt with a sort of personal crackme. I couldn't solve it a few months ago for some reason, probably a skill issue, but now I destroyed it as some sort of revenge.

---

## Unpacking via `WriteFile`

First of all, we see in Detect It Easy it's very likely packed, and also in PE-bear we see it's not really having an import table, so we need to solve it dynamically. Right away we open it in a debugger. We got plenty of options to deal with it. First of all, we enabled ScyllaHide for the anti-debugging. Then to solve the packer, we had a lot of ways. One of them is just simply using the VirtualAlloc method or whatever, but there is always a shortcut I love to go with: whenever a program is printing or taking an input, just put a breakpoint on WriteFile and ReadFile. Almost 90% of the time you're gonna break the packer. Even if it's not there, it's okay, we always got other things to do. Today this method worked, so I'm not gonna leave it there. It worked, and let's go analyze it statically.

![x64dbg stopped on WriteFile](images/01-x64dbg-writefile-breakpoint.png)

---

## Dumping & Analyzing the Check

After dumping it with Scylla and fixing the import table, we take a look at the code. The code is very standard: taking the length of your input and doing an iteration. Then it will copy your first 5 letters of whatever input you entered, whether it's 46 bytes or 1 character or whatever. It will take the first 5 letters.

![Scylla with the rebuilt IAT](images/02-scylla-dump-iat.png)

![Decompile of the check, first half](images/03-decompile-check-head.png)

![Decompile of the check, second half](images/04-decompile-check-tail.png)

Excerpt from the start of the check:

```c
common_fgets<char>(&Userinput,64,uVar4);
for (LengthOfInput = strlen((char *)&Userinput);
    (LengthOfInput != 0 &&
    (((&CurrentLetter)[LengthOfInput] == '\n' || ((&CurrentLetter)[LengthOfInput] == '\r'))));
    LengthOfInput = LengthOfInput - 1) {
  (&CurrentLetter)[LengthOfInput] = '\0';
}
```

<details>
<summary>Full decompile of the check</summary>

```c
common_fgets<char>(&Userinput,64,uVar4);
for (LengthOfInput = strlen((char *)&Userinput);
    (LengthOfInput != 0 &&
    (((&CurrentLetter)[LengthOfInput] == '\n' || ((&CurrentLetter)[LengthOfInput] == '\r'))));
    LengthOfInput = LengthOfInput - 1) {
  (&CurrentLetter)[LengthOfInput] = '\0';
}
uVar5 = 0;
5LettersCopy[0] = 0;
5LettersCopy[1] = 0;
5LettersCopy[2] = 0;
5LettersCopy[3] = 0;
5LettersCopy[4] = 0;
do {
  if (LengthOfInput <= uVar5) break;
  5LettersCopy[uVar5] = *(byte *)((longlong)&Userinput + uVar5);
  uVar5 = uVar5 + 1;
} while (uVar5 < 5);
local_res8 = 1;
do {
  uVar6 = local_res8 - 1;
  bVar8 = (byte)uVar6;
  cVar3 = bVar8 * 27;
  sVar12 = (bVar8 & 3) + 1;
  bVar11 = (byte)local_res8;
  sVar14 = (bVar11 & 3) + 1;
  cVar13 = bVar8 * -98;
  cVar9 = bVar8 * 7;
  bVar8 = cVar3 + 0xa5U ^ 5LettersCopy[uVar6 % 5];
  local_98[uVar6] =
       ((bVar8 << sVar12 | bVar8 >> (8U - sVar12 & 0x1f)) ^ cVar13 + 0x37U) + cVar9 ^
       null_ARRAY_140012350[uVar6];
  bVar8 = cVar3 - 0x40U ^ 5LettersCopy[uVar6 + (local_res8 / 5) * -5 + 1];
  local_98[local_res8] =
       ((bVar8 >> (8U - sVar14 & 0x1f) | bVar8 << sVar14) ^ cVar13 - 0x2bU) + 7 + cVar9 ^
       null_ARRAY_140012350[local_res8];
  uVar1 = local_res8 + 1;
  sVar7 = (bVar11 + 1 & 3) + 1;
  bVar8 = cVar3 - 0x25U ^ 5LettersCopy[uVar6 + (uVar1 / 5) * -5 + 2];
  local_98[uVar1] =
       ((bVar8 << sVar7 | bVar8 >> (8U - sVar7 & 0x1f)) ^ cVar13 + 0x73U) + 0xe + cVar9 ^
       null_ARRAY_140012350[uVar1];
  uVar1 = local_res8 + 2;
  sVar10 = (bVar11 - 2 & 3) + 1;
  bVar8 = cVar3 - 10U ^ 5LettersCopy[local_res8 + (uVar1 / 5) * -5 + 2];
  local_98[uVar1] =
       ((bVar8 >> (8U - sVar10 & 0x1f) | bVar8 << sVar10) ^ (bVar11 - 1) * -0x62 + 0x11) +
       (bVar11 + 2) * '\a' ^ null_ARRAY_140012350[uVar1];
  uVar1 = local_res8 + 3;
  bVar8 = cVar3 + 0x11U ^ 5LettersCopy[local_res8 + (uVar1 / 5) * -5 + 3];
  iVar2 = local_res8 - 1;
  cVar13 = (char)iVar2;
  local_98[uVar1] =
       ((bVar8 << sVar12 | bVar8 >> (8U - sVar12 & 0x1f)) ^ cVar13 * -0x62 + 0xafU) +
       (bVar11 + 3) * '\a' ^ null_ARRAY_140012350[uVar1];
  uVar1 = local_res8 + 4;
  bVar8 = cVar3 + 0x2cU ^ 5LettersCopy[iVar2 + (1 - uVar1 / 5) * 5];
  local_98[uVar1] =
       ((bVar8 >> (8U - sVar14 & 0x1f) | bVar8 << sVar14) ^ cVar13 * -0x62 + 0x4dU) +
       (bVar11 + 4) * '\a' ^ null_ARRAY_140012350[uVar1];
  uVar1 = local_res8 + 5;
  bVar8 = cVar3 + 0x47U ^ 5LettersCopy[iVar2 + (uVar1 / 5) * -5 + 6];
  local_98[uVar1] =
       ((bVar8 >> (8U - sVar7 & 0x1f) | bVar8 << sVar7) ^ cVar13 * -0x62 - 0x15U) +
       (bVar11 + 5) * '\a' ^ null_ARRAY_140012350[uVar1];
  uVar1 = local_res8 + 6;
  bVar11 = cVar3 + 0x62U ^ 5LettersCopy[iVar2 + (uVar1 / 5) * -5 + 7];
  local_98[uVar1] =
       ((bVar11 >> (8U - sVar10 & 0x1f) | bVar11 << sVar10) ^ cVar13 * -0x62 + 0x89U) +
       (cVar13 + '\a') * '\a' ^ null_ARRAY_140012350[uVar1];
  uVar1 = local_res8 + 7;
  local_res8 = local_res8 + 8;
} while (uVar1 < 32);
uVar4 = FUN_140004858(1);
FUN_140005664(local_98,1,0x20,uVar4);
uVar4 = FUN_140004858(1);
FUN_140005018(10,uVar4);
return 0;
```

</details>

Then what happens? It does its own math or whatever it's gonna do. We don't really care. And that's sometimes how you should really deal with things: if you're gonna care about everything in reverse engineering, I assure you you're gonna fail in no time. So you have to think properly: do I need to deal with this math? Actually, not really. If I take a quick look at it, it is just doing some math, but it is not checking anything. It's just doing math on an array of its own that has the target bytes (`0x140012350`).

So what does the program actually do? After you enter your input, it takes your first 5 letters and just prints an output based on this math. So it can output random bullshit, blah, blah, blah, whatever, we don't care. How do we really get to the correct answer? There is no check like, "oh, you are correct" or "you are wrong." No, actually, you just have to get the correct output.

---

## Stride-5 Brute Force

So brute force here is the way. I decided to brute force this because actually the number of combinations is not that much. If you see, each key byte does not affect the whole array. The first one only affects indices 0, 5, 10, 15, 20, 25, 30. The second one only affects 1, 6, 11, and so on, and the third, fourth, and fifth do the same. So actually the number of possibilities is not that big. We decided to write a Python script for this, and apparently it worked:

```python
import itertools

cipher = bytes.fromhex(
    "d8 ca 7b da 48 1c ea ee 42 a4 f4 d3 ee a6 d1 74"
    # i only have 16 so cry about it jk i couldn't get the rest and def not due to skill issue
)


def rol8(val: int, shift: int) -> int:
  val &= 0xFF
  shift &= 7
  return ((val << shift) | (val >> (8 - shift))) & 0xFF


def decrypt_byte(i: int, key_byte: int, c_byte: int) -> int:
  b = ((i * 27 + 0xA5) & 0xFF) ^ key_byte
  s = (i & 3) + 1
  r = rol8(b, s)
  x = r ^ ((i * 0x9E + 0x37) & 0xFF)
  add = (x + (i * 7)) & 0xFF
  return add ^ c_byte


candidates = []
for k_pos in range(5):
  valid_chars = []
  for guess in range(0x20, 0x7F):
    if all(
        0x20 <= decrypt_byte(i, guess, cipher[i]) <= 0x7E
        or decrypt_byte(i, guess, cipher[i]) in (0x00, 0x0A, 0x0D)
        for i in range(k_pos, len(cipher), 5)
    ):
      valid_chars.append(chr(guess))
  candidates.append(valid_chars)

for combo in itertools.product(*candidates):
  key = "".join(combo)
  plaintext = bytes(
      decrypt_byte(i, ord(key[i % 5]), cipher[i]) for i in range(len(cipher))
  )
  print(f"Key: {key!r} -> {plaintext.decode('latin1')!r}")
```

```text
Key: 'qj0oM' -> 'FLAG{GF3yuOKnMzB'
```

(grab the rest of the bytes from `0x140012360` if you want the closing `}` too).

---

## Feedback for the Author

For the author (deo): stacking 6 elvn layers looks cool in PE-bear, but once the final layer unpacks everything into `.text` and `.rdata`, a simple WriteFile breakpoint catches the program already unpacked in memory and lets Scylla pull a clean dump and IAT without ever caring about the stub layers. If you want to make that harder, don't leave the whole unpacked binary sitting in memory at once. Unpack or decrypt chunks only when needed, scrub/re-encrypt after use, and mess with the IAT layout so Scylla doesn't get a free reconstruction.

Good crackme, though it has some ways around it. I assure you if this crackme had a genuinely strong packer and anti-debugging, it would probably be around level 5.5.

Anyways, see you soon. Omar.
