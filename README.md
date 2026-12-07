# DLCrypt.sys Local Privilege Escalation

Security assessment and working local-privilege-escalation (LPE) chain for
**DLCrypt.sys**, the DriveLock SE "Encryption driver" (version 26.2.2.19868).

- Target: `DLCrypt.sys`, 413392 bytes, PE32+ AMD64, legacy WDM software-encryption driver
- SHA-256: `3828cf5e2991a5511b6a2085794284d614a0acb5b63ef7d79f7c351afb49b3e1`
- Impact: **standard user to SYSTEM** (plus arbitrary file read and limited arbitrary file write)
- Status: LPE PoC was verified inside a secure lab environment. 

> **Research / defensive use only.** This weaponizes a real, Authenticode-signed
> driver. Run it only inside a disposable, isolated lab VM you own. Do not run it
> on any machine you are not authorized to test.

## The vulnerability

The control device `\Device\DLCrypt` (`\\.\DLCrypt`) is created with
`IoCreateDevice` and no security descriptor (no `IoCreateDeviceSecure`, no
`FILE_DEVICE_SECURE_OPEN`, no SDDL). It therefore gets the default device DACL
that grants every user access, and `IRP_MJ_CREATE` performs no caller
authorization. Any standard user can open the device and send IOCTLs.

The critical bug is the mount handler, **IOCTL `0x72000`** (METHOD_BUFFERED,
`FILE_ANY_ACCESS`). It is a classic confused deputy:

1. The request can ask the driver to run its mount worker as a
   `PsCreateSystemThread` **inside the calling process** (`+0x27c` = run-in-process,
   `+0x2d0` = PID 0 = caller).
2. That worker calls `ZwCreateFile` on a caller-supplied path with
   `GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE` from **KernelMode**, with neither
   `OBJ_FORCE_ACCESS_CHECK` nor `OBJ_KERNEL_HANDLE`. The file DACL is never
   evaluated, and the resulting read/write handle lands in the **caller's own
   user-mode handle table**.
3. The worker keeps that handle open while it reads a 64 KiB header and runs the
   PBKDF2 key-derivation function, then closes it on mount failure. A concurrent
   thread wins that window with `DuplicateHandle`, keeping a persistent
   read/write handle to any file not locked by sharing (for example a
   TrustedInstaller-owned image in `System32`).
4. Overwriting a SYSTEM-auto-launched image that is not currently mapped (the PoC
   uses `LogonUI.exe`) and triggering it yields code execution as SYSTEM.

A secondary flaw (same IOCTL) lets a standard user write 14 bytes at offset
`0x209` of any file at least `0x800` bytes long, and the dismount / info IOCTLs
lack ownership checks (denial of service, metadata disclosure). Full details,
call chains and reconstructed logic are in the report below.

See **[`analysis/driver-security-report.md`](analysis/driver-security-report.md)**
for the complete findings, dispatch map, IOCTL inventory and remediation, and
**[`analysis/evidence/`](analysis/evidence/)** for the radare2 commands,
key-function pseudocode and IOCTL CSV that back them.

## Repository layout

| Path | Contents |
|---|---|
| `DLCrypt.sys` | the analyzed driver binary (match the SHA-256 above before trusting it) |
| `analysis/driver-security-report.md` | full security assessment |
| `analysis/evidence/` | reproducible static-analysis commands, pseudocode, IOCTL inventory |
| `analysis/poc/` | the LPE chain, payload, race engine, and build files |

## Building the PoC

The exploit is cross-compiled from Linux with MinGW-w64 and `xxd`:

```sh
sudo pacman -S mingw-w64-gcc xxd      # or your distro's equivalent packages
cd analysis/poc
make                                  # builds x64 and x86 self-contained exploits
```

This produces `dlcrypt_lpe.exe` / `dlcrypt_lpe32.exe` (the SYSTEM-shell payload
is embedded via a generated `payload.h`). `make clean` removes the build output.
Build internals, manual commands and every tuning flag are documented in
**[`analysis/poc/README.md`](analysis/poc/README.md)**.

## Reproducing the LPE chain (lab only)

1. **Isolate.** Use a disposable Windows VM with no network path to anything you
   care about. Take a clean snapshot before you start so you can roll back.
2. **Install the target.** Install DriveLock SE (or just its driver) so
   `DLCrypt.sys` loads, and confirm it:
   ```bat
   sc query type=driver | findstr /i dlcrypt
   ```
3. **Drop to standard privilege.** Create a non-administrator test user, log in
   interactively, and copy `dlcrypt_lpe.exe` somewhere writable. The payload is
   embedded, so the single `.exe` is enough.
4. **Run the exploit as the standard user:**
   ```bat
   dlcrypt_lpe.exe
   ```
   It saves a backup of the target image to `C:\Users\Public`, wins the handle
   race, overwrites `C:\Windows\System32\LogonUI.exe` with the payload, and then
   logs the session off so Winlogon launches the payload as SYSTEM at the welcome
   screen. The race is probabilistic; rerun freely, and read the printed NTSTATUS
   histogram to see why a round lost (`0xC0000043` means the target was mapped or
   share-locked).
5. **Verify SYSTEM.** Sign back in. A SYSTEM `cmd.exe` is waiting on your desktop,
   and the proof file `C:\Users\Public\dlcrypt_lpe_proof.txt` exists. The payload
   relaunches the real credential UI from its backup so login still works.
6. **Clean up**, from the SYSTEM shell:
   ```bat
   copy /y C:\Users\Public\dlcrypt_LogonUI.exe.bak C:\Windows\System32\LogonUI.exe
   taskkill /f /im logonui.exe & del C:\Windows\System32\LogonUI.exe.dlcrypt_orig
   ```
   Or just roll back the VM snapshot. `sfc /scannow` also repairs the image.

Expect AV/EDR noise: a modified `System32` image is exactly what they flag.
Useful variants (`--binary`, `--no-logoff`, race tuning, the raw primitive in
`dlcrypt_handle_race.exe`, etc.) are listed in `analysis/poc/README.md`.
