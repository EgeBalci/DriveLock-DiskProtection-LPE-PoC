# Windows Driver Security Assessment

## Executive summary
- Driver: DLCrypt.sys (DriveLock SE "Encryption driver", version 26.2.2.19868), `./c02d13301a2c9194726f25ac04c012ce/DLCrypt.sys`, 413392 bytes
- SHA-256: 3828cf5e2991a5511b6a2085794284d614a0acb5b63ef7d79f7c351afb49b3e1
- Architecture: PE32+ AMD64, native subsystem, legacy WDM (software encrypted-container / virtual disk driver, no hardware dependency)
- Signer: Authenticode signature present (DriveLock SE); chain not validated locally
- PDB: `DLCrypt.pdb` GUID A3D517FE-604C-488A-84C8-5D0194BB85A4
- Linker timestamp: 2026-11-12 (may be forged)
- Overall risk: **Critical**
- Assessment limitations: static only; the INF / installer was not available, so a deployment-time device security override cannot be excluded; KDF timing (race window size) not measured.

Hardware requirement: none. The driver creates a pure software control device in DriverEntry; analysis continued.

## Attack-surface summary
| Surface | Evidence | Reachability | Risk |
|---|---|---|---|
| `\Device\DLCrypt` / `\\.\DLCrypt` control device | IoCreateDevice @0x140062186, no SDDL, Characteristics=0 | Likely low-privilege | Critical |
| IOCTL 0x72000 mount | 0x140012640 -> 0x140014610 kernel-mode ZwCreateFile on caller path | Likely low-privilege | Critical |
| IOCTL 0x7200c / 0x73fe8 dismount | 0x140014420 | Likely low-privilege | Medium |
| IOCTL 0x72030 / 0x72048 info | container paths of all users | Likely low-privilege | Low |
| IOCTL 0x72034 symlink query, 0x72008 file probe | kernel-mode object opens on caller names | Likely low-privilege | Low |
| `\Device\DLCryptVolume_N_*` volume devices | IoCreateDevice @0x14001257f, no SDDL | Depends on mounted FS | Informational |

## Device and access-control analysis
### Device objects and interfaces
- Control device `\Device\DLCrypt`, symlink `\DosDevices\DLCrypt` (0x1400620e0). DeviceType 0x22, ext size 4, ext[0]=1 marks it as control device, Flags |= DO_DIRECT_IO (`or [dev+0x30],0x10`).
- Volume devices `\Device\DLCryptVolume_%d_%c` (type FILE_DEVICE_DISK) with drive letters `\DosDevices\Global\%c:` or `\DosDevices\%c:` created on mount.

### Security descriptors
- `IoCreateDevice` (not `IoCreateDeviceSecure`), no SDDL string anywhere in the binary, `FILE_DEVICE_SECURE_OPEN` not set, Exclusive = FALSE. The device therefore receives the default device-object DACL, which grants Everyone read/execute access (sufficient for `CreateFile` with read access and for FILE_ANY_ACCESS IOCTLs).

### Create/open authorization
- IRP_MJ_CREATE (jump-table case 0 in 0x1400121c0) completes with STATUS_SUCCESS without any caller SID, privilege, or process check.

### Reachability conclusion
**Likely low-privilege.** No code-level restriction exists; only an installer-applied registry/INF security override (not available for review) could change this.

## Dispatch map
| Major function / callback | Address | Purpose |
|---|---:|---|
| IRP_MJ_CREATE (0x00) | 0x1400121c0 | succeed unconditionally (control) |
| IRP_MJ_CLOSE (0x02) | 0x1400121c0 | succeed |
| IRP_MJ_READ / WRITE (0x03/0x04) | 0x1400121c0 | volume: queued to worker 0x1400137a0 -> 0x140014e90 |
| IRP_MJ_FLUSH (0x09) | 0x1400121c0 | succeed |
| IRP_MJ_DEVICE_CONTROL (0x0E) | 0x1400121c0 -> 0x140012640 | control: codes 0x72000..0x73fe8 handled synchronously in caller context |
| IRP_MJ_SHUTDOWN (0x10) | 0x1400121c0 | flush/dismount loop |
| IRP_MJ_CLEANUP (0x12) | 0x1400121c0 | succeed |
| IRP_MJ_PNP (0x1B) | 0x1400121c0 | minimal handling |
| DriverUnload | 0x140013a90 | cleanup |

## IOCTL inventory
See `evidence/ioctl-inventory.csv`. All control-device codes are DeviceType 7, METHOD_BUFFERED, FILE_ANY_ACCESS (0x72000, 0x72008, 0x7200c, 0x72018, 0x72030, 0x72034, 0x72038, 0x72048, 0x73fe8). Standard disk/mountdev codes are only serviced on volume devices. High-risk handler: **0x72000 (mount)**.

## Findings

### [CRITICAL] Mount IOCTL opens any caller-named file for read/write from kernel mode and leaks the handle into the caller's handle table
- **Confidence:** High for the access-check bypass and handle placement; Medium for race reliability (window size not measured).
- **CWE:** CWE-782, CWE-269, CWE-732-like confused deputy (CWE-441)
- **Affected IOCTL:** 0x00072000 (DeviceType 7, Function 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
- **Handler:** 0x140012640 -> 0x140014320 -> 0x140013550 -> 0x1400137a0 -> 0x140014610
- **Reachability:** `\\.\DLCrypt`, default DACL, no create-time or per-IOCTL authorization.
- **Attacker-controlled input:** SystemBuffer+0x4 file path (any path; `\??\` is prepended), +0x27c (run worker inside a process), +0x2d0 (PID, 0 = caller), +0x26c (read-only flag; 0 requests write), +0x274 (share mode), +0x258 (letter index <= 25), +0x25c (volume number). Only OutputBufferLength >= 0x2dc and letter index are validated.
- **Privileged sink:** `ZwCreateFile(&ext->FileHandle, 0xC0100000 /*GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE*/, OA{Attributes=0x40}, ..., FileAttributes 0x84, Share 3|0, FILE_OPEN, 0x822)` at 0x14001487a. Called from a kernel thread, so PreviousMode is KernelMode; `OBJ_FORCE_ACCESS_CHECK` (0x400) is absent, so the file DACL is not evaluated. `OBJ_KERNEL_HANDLE` (0x200) is also absent.
- **Impact:** When +0x27c != 0 and +0x2d0 == 0, 0x140013550 opens the caller's own process (ObOpenObjectByPointer, KernelMode) and `PsCreateSystemThread` runs the worker inside the caller's process. The resulting read/write file handle to an arbitrary (for example SYSTEM-only, administrator-only, or TrustedInstaller-owned) file is inserted into the **caller's user-mode handle table**. It stays valid while the driver reads the 64 KiB header and runs the password KDF (BCryptDeriveKeyPBKDF2 is imported) before closing it on failure. A concurrent thread of the caller can duplicate that handle and keep a persistent GENERIC_WRITE handle to any file not locked by sharing, which allows overwriting service binaries, DLLs or configuration used by SYSTEM: local privilege escalation from standard user. The same path also gives arbitrary file read.
- **Evidence:** 0x140013550 (`PsLookupProcessByProcessId` / `IoGetCurrentProcess`, `ObOpenObjectByPointer(...,0x200,0,0x1fffff,0,0,&h)`, `PsCreateSystemThread(...,h,...,0x1400137a0,...)`); 0x1400137a0 builds `\??\` + buf+4; 0x14001481a..0x14001487a (disposition FILE_OPEN via ecx=1 at 0x1400146b1, share `cmovne` on +0x274, Attributes 0x40 at 0x140014690).
- **Missing or ineffective controls:** no device ACL, no caller authorization, no `OBJ_FORCE_ACCESS_CHECK`, no `IO_FORCE_ACCESS_CHECK`, no `OBJ_KERNEL_HANDLE`, no impersonation of the caller, no restriction on PID selection beyond same-session.
- **Limitations:** Requires the file not to be open by others with incompatible sharing (images currently mapped cannot be opened for write). The handle lifetime window depends on KDF cost; the race is probabilistic but can be retried indefinitely. Each attempt on a file >= 0x800 bytes also modifies it (see next finding).
- **Remediation:** restrict the control device to SYSTEM and the DriveLock service SID via `IoCreateDeviceSecure`/`FILE_DEVICE_SECURE_OPEN`; open containers with `OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK` (or `IoCreateFileEx` with `IO_FORCE_ACCESS_CHECK`) under the caller's security context; never create handles for kernel use in a user process handle table; remove caller-selectable PID context.

#### Call chain
```text
CreateFile(\\.\DLCrypt)            default DACL, CREATE always succeeds
  -> IRP_MJ_DEVICE_CONTROL 0x72000 (0x1400121c0, ext[0]==1, code in [0x72000,0x73fe8])
  -> 0x140012640: OutputBufferLength >= 0x2dc
  -> 0x140014320: buf+0x258 <= 25; 0x140012450 creates \Device\DLCryptVolume_N
  -> 0x140013550: buf+0x27c!=0, buf+0x2d0==0 -> IoGetCurrentProcess -> ObOpenObjectByPointer(KernelMode)
               -> PsCreateSystemThread(ProcessHandle = caller process)
  -> 0x1400137a0: path = "\??\" + buf+4
  -> 0x140014610: ZwCreateFile(GENERIC_RW, Attributes=0x40, FILE_OPEN)   [no access check, user-table handle]
  -> ZwReadFile 64 KiB, KDF, ZwWriteFile 14 bytes @0x209, ZwClose on failure
```

#### Reconstructed logic
```c
// 0x140013550
if (req->RunInProcess) {
    PEPROCESS p = req->Pid ? lookup_same_session(req->Pid) : IoGetCurrentProcess();
    ObOpenObjectByPointer(p, OBJ_KERNEL_HANDLE, NULL, PROCESS_ALL_ACCESS, NULL, KernelMode, &hProc);
}
PsCreateSystemThread(&hThr, THREAD_ALL_ACCESS, NULL, hProc, NULL, VolumeThread, ctx);
// 0x140014610 (inside VolumeThread)
InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE, NULL, NULL); // no FORCE_ACCESS_CHECK, no KERNEL_HANDLE
ZwCreateFile(&ext->hFile, GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE, &oa, &iosb, NULL,
             FILE_ATTRIBUTE_NORMAL|FILE_ATTRIBUTE_SYSTEM, req->Exclusive ? 0 : 3, FILE_OPEN, 0x822, NULL, 0);
```

### [HIGH] Mount IOCTL writes 14 bytes into any existing file >= 0x800 bytes
- **Confidence:** High
- **CWE:** CWE-782, CWE-441
- **Affected IOCTL:** 0x72000
- **Handler:** 0x140014610 (ZwWriteFile after the header read)
- **Reachability:** as above; works with the default System-process worker (+0x27c = 0) too.
- **Attacker-controlled input:** file path.
- **Privileged sink:** `ZwWriteFile(h, ..., buf+0x209, 0xe, &offset=0x209)` executed before header validity is enforced (only two early-exit conditions on bytes 0x209..0x216 of the file).
- **Impact:** standard user can corrupt bytes 0x209..0x216 (usage counters and a KUSER_SHARED_DATA timestamp) of protected files (system binaries not in use, registry hive backups, configuration), causing denial of service or integrity loss. Content is not attacker-chosen.
- **Evidence:** pseudocode of 0x140014610, ZwWriteFile following FUN_140010a40.
- **Missing or ineffective controls:** same as above.
- **Limitations:** file must be openable with share 3/0 for write.
- **Remediation:** validate the container header before any write and perform all access with access checks.

### [MEDIUM] Any user can dismount any or all encrypted volumes
- **Confidence:** High
- **CWE:** CWE-285
- **Affected IOCTL:** 0x7200c (single), 0x73fe8 (all, with force flag at +0xc)
- **Handler:** 0x140012640 -> 0x140014420
- **Impact:** denial of service / possible data loss for other users' mounted containers.
- **Remediation:** per-volume ownership check and secure device ACL.

### [MEDIUM] Low-privilege user can create global drive letters backed by own container
- **Confidence:** Medium
- **CWE:** CWE-284
- **Affected IOCTL:** 0x72000 with a valid self-made container
- **Handler:** 0x140012450 / 0x140013e70 (`\DosDevices\Global\%c:` when OS >= 10 and +0x270 == 0)
- **Impact:** a standard user can plant a global drive letter (unused letters only, IoCreateSymbolicLink fails on collision) whose content they control; privileged software that resolves paths on that letter may be redirected.
- **Limitations:** exploitation depends on third-party privileged software referencing a free drive letter.

### [LOW] Kernel-mode object probes and container disclosure
- 0x72008: kernel-mode `ZwCreateFile(GENERIC_READ, FILE_OPEN)` on caller path, returns status: file existence oracle bypassing directory ACLs.
- 0x72034: `ZwOpenSymbolicLinkObject` kernel-mode on caller name, returns target.
- 0x72030 / 0x72048: disclose container paths, drive letters and metadata of all users' mounts.

## Non-findings and effective mitigations
- `MmMapLockedPagesSpecifyCache` (0x140014e90) maps the IRP MDL for volume read/write only; no caller-controlled address.
- `ObReferenceObjectByHandle` calls use handles the driver itself created; no user handle is referenced with KernelMode.
- No physical memory, MSR, port I/O, or token APIs imported.
- Standard disk IOCTLs on volume devices write fixed-format data with length checks.
- The PID-selected worker context is restricted to the caller's session (PsGetProcessSessionId check), but ObOpenObjectByPointer uses KernelMode so even PPL processes in the same session can host the worker thread; impact limited to the handle placement described above.

## Unresolved questions
- Whether the DriveLock installer sets a restrictive security descriptor on `\Device\DLCrypt` (registry `Security` value or post-install ACL). If it does, all findings require that principal.
- KDF iteration count / time, which determines race-window size.
- Exact semantics of flags +0x278, +0x280, +0x284.

## Remediation priorities
1. Create the control device with `IoCreateDeviceSecure` (SDDL limited to SYSTEM and the service SID) and `FILE_DEVICE_SECURE_OPEN`.
2. Open container files with `OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK` in the requesting user's security context; drop the run-in-user-process option.
3. Validate the container header before any write.
4. Add ownership checks to dismount and info IOCTLs; remove the symlink/file probe IOCTLs or restrict them.

## Appendix A: IOCTL decoding
| IOCTL | DevType | Func | Method | Access |
|---|---|---|---|---|
| 0x72000 | 7 | 0x800 | BUFFERED | ANY |
| 0x72008 | 7 | 0x802 | BUFFERED | ANY |
| 0x7200c | 7 | 0x803 | BUFFERED | ANY |
| 0x72018 | 7 | 0x806 | BUFFERED | ANY |
| 0x72030 | 7 | 0x80c | BUFFERED | ANY |
| 0x72034 | 7 | 0x80d | BUFFERED | ANY |
| 0x72038 | 7 | 0x80e | BUFFERED | ANY |
| 0x72048 | 7 | 0x812 | BUFFERED | ANY |
| 0x73fe8 | 7 | 0xffa | BUFFERED | ANY |

## Appendix B: Key functions
See `evidence/key-functions.md`.

## Appendix C: Evidence commands
See `evidence/commands.txt`.

## Proof of concept
`poc/dlcrypt_handle_race.c` (not compiled or executed during the audit). It demonstrates the critical finding by capturing the leaked read/write handle to a caller-chosen protected file; writing is opt-in.
