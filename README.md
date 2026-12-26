# Vacbin

Vacbin collects security analyses of Counter-Strike 2 cheats and cheat loaders, free and paid. Each one tries to answer a single question for people who are thinking about running one: **is this thing malware, or just a cheat?**

Cheats are an easy way to deliver malware. They ask for administrator rights, tell you to turn off or exclude your antivirus, inject code into other processes and come from sources nobody can vouch for. A stealer or RAT dressed up as a free aimbot looks like any other cheat from the outside. The reports here look inside.

Vacbin doesn't host cheats, help anyone use them, or say they're safe from bans. Using any cheat breaks Valve's rules and can get your account VAC-banned or game-banned. "No malware found" is a statement about your PC, not your Steam account.

## Analyses

| Loader / cheat | Build analysed | Verdict | Report |
|---|---|---|---|
| ExLoader → SharkHack | ExLoader 4.0.69+3386, SharkHack rev 1790244024 (Dec 2026) | Loader: **riskware**. Module: **no malware found** | [exloader/sharkhack](exloader/sharkhack/README.md) |
| ExLoader → all 141 catalog mods | ExLoader 4.0.69+3386 catalog, 321 packages fetched 26 Dec 2026 | No RAT, stealer or dropper found. **Riskware:** Celestial 1.12.2, Extender, Night DLC/Nightix, MayrrX64, HPP v4. **Undetermined:** XONE (×2), NAIM, Celestial 1.16.5 | [exloader](exloader/README.md) |

## Verdicts

| Verdict | Meaning |
|---|---|
| **Malicious** | Steals data, gives someone else remote control, installs other software secretly, or otherwise works against the person running it. |
| **Riskware** | No malicious payload found, but it does things that leave the PC exposed: antivirus exclusions, kernel drivers, running code the server picks, uploading files or identifiers, hiding its tracks. |
| **No malware found** | Behaves like the cheat it claims to be. That covers only the build that was analysed. |
| **Undetermined** | Couldn't be unpacked or decrypted far enough to tell. |

A verdict covers the exact file hashes listed in its report. Loaders usually download modules from a server, so what you get tomorrow can be different from what was analysed.

## How the analyses are done

- **Static analysis only.** Samples are disassembled and decompiled, never run. Downloaded files are kept inert (renamed, marked as coming from the internet) and are not redistributed here.
- **Hashes, not uploads.** Samples aren't uploaded to public scanners. Public sandbox reports that already exist are cited and linked where relevant.
- **Evidence in every claim.** Reports give SHA-256 hashes, the offsets or addresses behind each finding, and the code or tool output that supports it. They separate what the code *can* do from what was actually seen, and spell out what couldn't be checked.
- **Defanged indicators.** Domains and URLs from samples are written as `example[.]com` and `hxxps://`. Embedded secrets are left out.

Each folder is named after the loader or distributor, then the cheat: `<loader>/<cheat>/README.md`. A `<loader>/README.md` covers a loader's whole catalog.

## Using a report

If a report says a loader adds antivirus exclusions, installs offers or sends identifiers, its last section lists what to check and clean up if you already ran it.

Disagree with a verdict, or have a newer build? Open an issue with the file's SHA-256 and where it came from. Please don't attach samples to issues.

## License

The reports in this repository are licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE). You can share and adapt them for any purpose as long as you credit Vacbin and link to the license. Names of the cheats, loaders and companies discussed belong to their owners.
