[← Vacbin](../../README.md)

*See also: [every mod in the ExLoader catalog](../README.md).*

# ExLoader and SharkHack: is it malware?

Short answer: **no, not in the build I looked at, but I wouldn't put it on a computer I care about.**

ExLoader is a game-cheat loader for Windows from `com.swiftsoft`. SharkHack is one of the free Counter-Strike 2 cheats it hands out. I wanted to know whether either one is a trojan, a RAT, a stealer or a dropper. I worked entirely offline and never ran either of them. I decrypted the SharkHack module the loader downloads and read it.

- **SharkHack (the payload)** is an ordinary internal CS2 cheat. It has no network code. It doesn't touch browser, Discord, wallet or Steam login data, sets up no persistence and carries no second payload. The parts that look shady (raw `ntdll` calls, thread hijacking, memory patching) are aimed at CS2's anti-cheat, not at the user.
- **ExLoader (the loader)** is not a dropper in the usual sense, because it delivered exactly what it advertises. It is still high-risk riskware. It runs as administrator, can add Microsoft Defender exclusions, injects server-chosen code into games, can start kernel drivers, has an anti-forensics "Eraser", sends your Steam ID when you launch a mod, and lets the server steer a crash-report feature that uploads a local file.

The dropper risk is about what ExLoader *could* deliver, not what it delivered when I checked. The server decides which module you get, and that module runs with admin rights behind a Defender exclusion. My verdict covers one SharkHack build (revision `1790244024`, fetched on 26 December 2026) and one loader build (4.0.69+3386).

Everything below is static analysis. Domains are defanged, and I left out an embedded Google Analytics API secret.

---

## Contents

1. [What was analysed](#what-was-analysed)
2. [How I worked](#how-i-worked)
3. [The installer](#the-installer)
4. [The loader application](#the-loader-application)
5. [What it sends over the network](#what-it-sends-over-the-network)
6. [The crash-file upload](#the-crash-file-upload)
7. [Getting SharkHack without logging in](#getting-sharkhack-without-logging-in)
8. [Decrypting the module](#decrypting-the-module)
9. [What SharkHack actually does](#what-sharkhack-actually-does)
10. [Public sandbox and hash results](#public-sandbox-and-hash-results)
11. [Limits](#limits)
12. [If you already ran it](#if-you-already-ran-it)

---

## What was analysed

| Artifact | Size | SHA-256 |
|---|---:|---|
| `ExLoader_Installer.exe` (outer WinRAR SFX) | 16,568,786 | `12c7580252330762c32629d3263e6987c8310d3ed43472e589bc1ce11efa5050` |
| Inner installer runner | 90,112 | `941ef041236b69d717e241e4d5759972995c93428410f03ad7617a2594ae9272` |
| Installer `data/app.so` | | `b5a65100cd0f0061d046d91ab549c297219e0cda7e571f65d8add6e0cf5409c0` |
| `ExLoader.zip` (app 4.0.69+3386) | 21,424,948 | `f1b7ed4033a74627b1ea9c1c8af99d1bbf9b7c523480879546a4b2bcfee4f235` |
| `ExLoader.exe` | 206,336 | `789d6232bf3ed9485b50f3282c75390f78bedac681a75579d21f3ce17fb11905` |
| App `data/app.so` | 18,695,048 | `fe96da16746d5ef2152645d35c6616c4ad24d98c261d9a46bf42a163e4125ff4` |
| SharkHack package `modifications/241_1790244024.dat` | 1,361,728 | `fad4650a3c86155b64d33acda40a386f5877f0ec9148bfc034587cb07e688a5c` |
| SharkHack DLL (decrypted) | 4,985,856 | `0f6bc358a2856dc64239630bf4a52e5bed0ad6024b526c4e916ab2c09603996f` |
| Public catalog `offline/modifications.dat` | 693,440 | `994bf5990ffca48aa401f6bb66f4e7b7ef90d57d5c5b80f16c9659ef0ca0ac05` |

None of the executables carry an Authenticode signature.

Unless I say otherwise, a hex address in the ExLoader sections is a **file offset inside the uncompressed 4.0.69+3386 `data/app.so`**. Addresses in the SharkHack section are virtual addresses at the DLL's image base, `0x180000000`.

## How I worked

The ground rules:

- Nothing was executed: not the installer, not `ExLoader.exe`, not the DLL. I didn't log in and I didn't launch a mod.
- I kept samples outside the working tree. Anything saved from a sample or a server got an `.inert` suffix and a Windows `Zone.Identifier` stream (`ZoneId=3`), and was written with exclusive create so existing evidence couldn't be overwritten.
- The only requests I made to ExLoader infrastructure were anonymous GETs for public files: the app ZIP, `offline/modifications.dat`, `offline/games.dat` and the SharkHack package.
- Hash lookups sent hashes only. No sample went to a scanner.

### Tools

- **REA** for PE metadata: imports, exports, certificates, resources and entropy. Its Ghidra provider wasn't configured on this machine, so I ran Ghidra myself.
- **Ghidra 12.2 headless** for the native wrappers and the SharkHack DLL, with a few small scripts (below).
- **Capstone 5** from Python for targeted disassembly and byte scans.
- A set of **Python helpers for Dart AOT snapshots**. ExLoader is a Flutter app, so nearly all of its logic is compiled Dart inside `app.so`, with no symbols in the usual sense.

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
| Kernel drivers | two launch paths | Calls a helper that creates and starts a driver service. Reads, but doesn't change, the HVCI and vulnerable-driver-blocklist settings. The ZIP contains no `.sys` file; a driver would come with a module. |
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

---

## Getting SharkHack without logging in

I wanted the actual payload, ideally without authenticating to ExLoader. The client has an offline fallback, so I traced whether it gets there without logging in. It does. Here is the branch in `connectionErrorCallback` (`0x86e41c`), reconstructed from the disassembly. The Dart below is my reconstruction from the call targets, not decompiler output.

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

## Decrypting the module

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

---

## What SharkHack actually does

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

### Verdict on the module

SharkHack is what it says on the tin. It reads and draws game state, patches CS2 to dodge its integrity check, injects a few menu scripts, saves overlay positions and configs, and shows an ad. Using it breaks CS2's terms and could get your account banned. I found no sign that it steals data, spies on you or downloads anything.

---

## Public sandbox and hash results

I searched for the hashes; nothing was uploaded.

- **The installer hash** (`12c75802…`) appears as `ExLoader_Installer.exe`, 15.8 MB, in a third-party GitHub release ([droxxsft/23](https://github.com/droxxsft/23/releases/tag/hbnm%C3%B6), dated 2026-12-03). That copy is byte-identical to mine.
- **`ExLoader.exe` and the SharkHack DLL** got no search hits. That only means nothing indexed them. It is not a clean VirusTotal verdict, which I couldn't query this way.
- **ANY.RUN, 2025 and 2026 installer runs** ([2026](https://any.run/report/8b6cfa5859803acb651d6a3538bbbea4f0f8b7297b628232e51c6d681aff952a/5b3ac2a3-f511-4744-a97e-d3fdbe5e3370), [2025](https://any.run/report/75243dbdd7668c07417eb463d1b4f24d8ff4781b6d5aa0522afb2509b920cf9c/71651349-c732-4dde-88a3-2ef91fafbf8a)) show Defender exclusions through PowerShell and external-IP lookups, matching the code. One run has a heuristic tag, "looks like stealing of personal data". That's a behaviour guess, not a signature, and it fits the device-info and IP collection described above. The odd executable names in those runs (`sendingoptionbelow.exe`, `tipscheaperreviews.exe`, `cleanupcontrolyoutusage.exe`) look like ExLoader's name randomisation, though I haven't confirmed that.
- **ANY.RUN njRAT report** ([2021](https://any.run/report/7ec59d26fc48ff143c46aea4948a32e1b06e901e4e50e12a147f6cb12217974c/fc105be7-3969-451c-92c3-b0079446072b)): a file called `ExLoader.exe` from July 2021 on 32-bit Windows 7. It dropped `server.exe` and `video.exe` and triggered njRAT C2 signatures. It shares nothing with the current build, which is a Flutter app with different hashes. It could be a fake that borrowed the name. Whatever it is, it isn't evidence about the current loader.
- Gridinsoft's online scanner listed no threats for the hash it had.

## Limits

- **One build of each.** The server can push a different SharkHack, or a different module, tomorrow. The loader will run whatever it gets, as admin.
- **Static only.** I traced what the code is written to do. I didn't observe what a real session sends, what the server returns, or whether a Defender exclusion actually takes effect.
- **Indirect calls.** Dart dispatch and C++ virtual calls aren't all resolved. In SharkHack, I classified indirect calls by the decoded names around them and reviewed every function that decrypts a string. The rest is library and rendering code.
- **Missing pieces.** The SharkHack resource archive (`SharkHack.tar.xz`) returned 404, so I don't know what (probably fonts or images) would land in `C:\SharkHack`. No driver `.sys` was available to review.
- **Old samples.** The njRAT-tagged 2021 file wasn't analysed here.

## If you already ran it

1. Open **Windows Security → Virus & threat protection → Manage settings → Exclusions** and remove anything you didn't add yourself.
2. Check installed programs and your browser's homepage and search engine for bundled offers (Opera, Yandex, Avast).
3. Uninstall ExLoader and delete `%APPDATA%\com.swiftsoft` and `C:\SharkHack` if they exist.
4. Treat your Steam account as linked to cheat use. The loader reports your Steam ID on launch, and CS2 may ban cheat users.
5. If you're investigating rather than cleaning up, collect logs first. The Eraser feature can remove Prefetch, event-log and SRUM traces.
