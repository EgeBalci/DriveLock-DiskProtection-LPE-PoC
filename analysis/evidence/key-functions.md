# Key functions (DLCrypt.sys, md5 dir c02d13301a2c9194726f25ac04c012ce)

| VA | Proposed name | Role |
|---|---|---|
| 0x140062000 | DriverEntry | Sets MajorFunction[0,2,3,4,9,0xE,0x10,0x12,0x1B] = 0x1400121c0, DriverUnload = 0x140013a90 |
| 0x1400620e0 | CreateControlDevice | IoCreateDevice(ext 4, `\Device\DLCrypt`, type 0x22, chars 0, non-exclusive), no SDDL, no FILE_DEVICE_SECURE_OPEN; symlink `\DosDevices\DLCrypt`; ext[0]=1 marks control device |
| 0x1400121c0 | DispatchAll | Control device: CREATE/CLOSE succeed unconditionally; DEVICE_CONTROL with code in [0x72000, 0x73fe8] calls 0x140012640 synchronously in caller context. Volume devices: IRP queued to per-volume worker thread |
| 0x140012640 | DeviceControl | IOCTL switch (control and volume codes) |
| 0x140014320 | MountVolume | Checks only letter index <= 25, creates volume device, starts worker |
| 0x140012450 | CreateVolumeDevice | IoCreateDevice `\Device\DLCryptVolume_%d_%c` (no SDDL) |
| 0x140013550 | StartVolumeThread | If buf+0x27c != 0: PsLookupProcessByProcessId(buf+0x2d0) (falls back to IoGetCurrentProcess), ObOpenObjectByPointer(KernelMode, PROCESS_ALL_ACCESS, OBJ_KERNEL_HANDLE), PsCreateSystemThread(ProcessHandle = that process) |
| 0x1400137a0 | VolumeThread | Builds `\??\` + buf+4 (or raw `\Device...` path), calls OpenContainer, then services queued IRPs |
| 0x140014610 | OpenContainer | ZwCreateFile(GENERIC_READ\|GENERIC_WRITE\|SYNCHRONIZE, ObjAttr=0x40, FILE_OPEN, share 3 or 0) KernelMode, no OBJ_FORCE_ACCESS_CHECK, no OBJ_KERNEL_HANDLE; ZwReadFile 64 KiB; header/KDF (0x140010a40); ZwWriteFile 14 bytes @0x209 |
| 0x140014550 | QuerySymlink | ZwOpenSymbolicLinkObject on caller-supplied name (IOCTL 0x72034) |
| 0x140014420 | DismountVolume | Used by 0x7200c / 0x73fe8 |
| 0x140013e70 | CreateDriveLetter | IoCreateSymbolicLink `\DosDevices\Global\%c:` / `\DosDevices\%c:` |

## Mount buffer (IOCTL 0x72000, METHOD_BUFFERED, OutputBufferLength >= 0x2dc)

| Offset | Size | Meaning (recovered from use) |
|---|---|---|
| 0x000 | 4 | out: driver status code |
| 0x004 | 0x208 | WCHAR container path (prefixed with `\??\` unless it starts with `\Device`) |
| 0x20c | 0x48 | password (wiped by driver after call) |
| 0x258 | 4 | drive letter index, must be <= 25 |
| 0x25c | 4 | volume number (device name uniqueness) |
| 0x260 | 4 | sector size (0 -> 0x200) |
| 0x264/0x268 | 4+4 | copied to volume ext 0xd8/0xdc |
| 0x26c | 4 | read-only flag (0 -> GENERIC_WRITE requested) |
| 0x270 | 4 | removable / global namespace selector |
| 0x274 | 4 | exclusive flag (ShareAccess 0 instead of 3) |
| 0x278..0x284 | | misc flags (unknown) |
| 0x27c | 4 | run worker thread inside a user process |
| 0x2d0 | 8 | PID for worker thread (0 -> caller) |
| 0x2d8 | 4 | global mode value (0..3) |
