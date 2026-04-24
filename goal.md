You are upgrading an existing Windows security tool called "Aegis".

Goal:
Design and implement a comprehensive Driver Communication Inspector that captures, correlates, and analyzes ALL legitimate communication between user-mode applications and kernel-mode drivers.

This tool must be designed for:
- defensive security analysis
- debugging
- reverse engineering in controlled environments
- transparency and stability

DO NOT implement stealth, bypass, or anti-cheat evasion techniques.

----------------------------------------
CORE OBJECTIVE
----------------------------------------

Capture and correlate EVERYTHING related to a specific driver:

1. How the driver is installed
2. How it is loaded
3. What device objects it exposes
4. Which processes communicate with it
5. What communication methods are used
6. What data is transmitted (safely previewed)
7. Timeline of all activity

----------------------------------------
COMMUNICATION TYPES TO SUPPORT
----------------------------------------

The system must support detection and logging of ALL major driver communication mechanisms:

### 1. Standard Device Communication
- CreateFile("\\\\.\\DeviceName")
- DeviceIoControl
- ReadFile / WriteFile
- CloseHandle

Capture:
- IOCTL codes
- input/output buffer sizes
- hex preview of buffers
- caller process info

----------------------------------------

### 2. System Call Layer (Observation Only)
Track usage patterns of relevant syscalls:

- NtCreateFile
- NtOpenFile
- NtDeviceIoControlFile
- NtReadFile / NtWriteFile
- NtClose

Log:
- process
- handle target
- status codes
- call frequency

Do NOT hook or patch system calls. Only observe via supported mechanisms.

----------------------------------------

### 3. Kernel Event Callbacks (Already partially implemented)
Ensure support for:

- PsSetLoadImageNotifyRoutine
- PsSetCreateProcessNotifyRoutineEx
- PsSetCreateThreadNotifyRoutine
- ObRegisterCallbacks
- CmRegisterCallbackEx

Capture:
- driver loads (.sys)
- process creation tied to driver usage
- thread creation inside monitored processes
- handle access to protected targets
- registry persistence related to drivers

----------------------------------------

### 4. Driver Load + Service Tracking

Monitor:
- CreateService / StartService
- registry keys:
  HKLM\SYSTEM\CurrentControlSet\Services\*

Capture:
- driver name
- image path
- load type
- start type
- timestamp
- digital signature status (user-mode)
- file hash (user-mode)

----------------------------------------

### 5. Device Object & Namespace Tracking

Enumerate and track:

- \Device\*
- \DosDevices\*
- \GLOBAL??\
- symbolic links to device objects

Map:
Device Name → Driver → Service → File Path

----------------------------------------

### 6. Handle-Based Communication Tracking

Using object callbacks:

- detect when processes open handles to device objects
- track desired access masks
- detect suspicious access patterns

Capture:
- process ID
- device name
- access rights
- handle duplication attempts

----------------------------------------

### 7. Optional Filter Driver Support (Safe Monitoring Only)

If applicable, design support for a legitimate filter/monitor driver that can observe:

- IRP_MJ_CREATE
- IRP_MJ_CLOSE
- IRP_MJ_DEVICE_CONTROL
- IRP_MJ_READ
- IRP_MJ_WRITE

Capture:
- IRP major function
- target device
- buffer lengths
- operation status

DO NOT modify or interfere with target driver behavior.

----------------------------------------

### 8. Memory Interaction Awareness

Detect when a process interacting with a driver also performs:

- VirtualAlloc / VirtualProtect
- shared memory usage
- section mapping (NtMapViewOfSection)

Correlate with:
- driver communication timing
- suspicious memory regions

----------------------------------------

### 9. ETW (Event Tracing for Windows) Integration

Integrate ETW providers where useful:

- Kernel-Process
- Kernel-ImageLoad
- Kernel-File
- Kernel-Registry

Use ETW to supplement:
- driver load timelines
- process activity
- file access related to drivers

----------------------------------------

### 10. Data Correlation Engine

Build a timeline system that correlates:

Example:

[Time 1] Service created
[Time 2] Driver loaded
[Time 3] Device created
[Time 4] Process opens handle
[Time 5] IOCTL calls begin
[Time 6] Thread spawned
[Time 7] Memory allocation occurs

Provide:
- full timeline view
- per-process breakdown
- per-driver breakdown

----------------------------------------

### 11. Logging & Output

For each interaction, log:

- timestamp
- process name + PID
- driver name
- device path
- communication type
- IOCTL code (if applicable)
- input size
- output size
- status code
- buffer preview (safe, truncated)
- correlation ID

Export:
- JSON logs
- timeline report
- session replay data

----------------------------------------

### 12. UI (ImGui-based)

Build a modern UI with:

Tabs:
- Drivers
- Devices
- Processes
- Communication
- Timeline
- Raw Events

Features:
- filter by driver/process
- search IOCTL codes
- expand event details
- view hex buffers
- export logs

----------------------------------------

### 13. Stability Requirements

- No kernel crashes
- Use proper synchronization (mutex/locks)
- Validate all pointers and buffers
- Never trust user input
- Do not block or modify system behavior unless explicitly configured
- Ensure clean driver unload

----------------------------------------

### 14. Security & Legitimacy

- No stealth techniques
- No bypassing protections
- No tampering with other drivers
- No undocumented patching
- Follow standard Windows driver guidelines

----------------------------------------

EXPECTED RESULT
----------------------------------------

A full-featured Driver Communication Inspector capable of:

- mapping drivers → devices → processes
- capturing all communication paths (IOCTL, syscalls, handles, IRPs)
- reconstructing full interaction timelines
- safely previewing transmitted data
- helping analyze how software communicates with kernel drivers

----------------------------------------

After implementation, provide:

- full source code
- architecture explanation
- data flow diagram
- test checklist
- example output logs