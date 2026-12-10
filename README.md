# AdaptixC2  -  Sulfer Build

Hardened fork of [AdaptixC2 v1.2](https://github.com/Adaptix-Framework/AdaptixC2) with significant beacon evasion upgrades, pre-applied stability fixes, 253 BOFs, and a SAP NetWeaver C2 profile.

This build is intended for authorized red team engagements. All evasion features are pre-integrated  -  deploy and go. Note: It is highly recommended to generate certificates using LetsEncrypt for you Domain along with some form of cloud fronting for the best results.

## What Changed

This fork modifies the **beacon agent source** (`src_beacon/beacon/`) and ships a production-ready `config/` directory. The Go server, client, listeners, and gopher agent are **unmodified upstream**.

### Evasion Upgrades

#### Hardware Breakpoint AMSI/ETW Bypass
Replaces the upstream patch-based AMSI bypass with a **hardware breakpoint approach** using debug registers (DR0/DR1). A Vectored Exception Handler (VEH) intercepts `AmsiScanBuffer` and `EtwEventWrite` at breakpoint hits and returns fake clean results.

- **Zero memory modification**  -  no byte-patching of `amsi.dll` or `ntdll.dll`, invisible to page-scanning EDRs (Intel AMS, CrowdStrike memory scanning)
- Uses **UD2 instruction** (not INT3) to set debug registers via exception context, bypassing `NtSetContextThread` ETW-TI telemetry (Event ID 4)
- Thread-local state prevents cross-thread interference during BOF execution
- Files: `AmsiPatch.cpp`, `EtwPatch.cpp`

#### Ekko Sleep Obfuscation
Full Ekko-style sleep obfuscation using `NtContinue` + timer-queue callbacks (x64). The beacon image is RC4-encrypted in memory during sleep and decrypted on wake.

- ROP chain: `VirtualProtect(RW)` -> `SystemFunction032(encrypt)` -> `WaitForSingleObject(sleep)` -> `SystemFunction032(decrypt)` -> `VirtualProtect(RX)` -> signal
- **Heap scrubbing**: XORs private heap blocks before/after sleep to clear strings and structures from memory
- x86 fallback: obfuscated `NtWaitForSingleObject`
- Partial-encryption variant (`SleepObfuscateWithEvent`) for event-driven sleep without the full Ekko chain
- File: `SleepObf.cpp`

#### PPID Spoofing for Process Creation
All `CreateProcess` calls from the beacon (spawning child processes, BOF process execution) attempt **PPID spoofing** first, falling back to normal creation on failure.

- Finds `explorer.exe` PID via `CreateToolhelp32Snapshot`
- Uses `InitializeProcThreadAttributeList` + `UpdateProcThreadAttribute` with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`
- Child processes appear parented to `explorer.exe` instead of the beacon process, breaking parent-child correlation detections
- File: `Commander.cpp`

#### BOF Memory Zeroing (Anti-Forensics)
After every BOF execution, all allocated memory regions are explicitly zeroed before being freed:

- **Section memory**: Each COFF section is zeroed via `memset` before `NtFreeVirtualMemory`
- **Function map**: The `mapFunctions` region (resolved imports) is flipped to `PAGE_READWRITE`, zeroed, then freed
- **Cleanup state tracking**: `g_bofCleanup` struct tracks all allocations for guaranteed cleanup, even on BOF crash
- Prevents memory forensics tools from recovering BOF code, strings, or resolved function pointers from freed pages
- File: `bof_loader.cpp`

#### BOF Crash Recovery
BOFs that crash (access violations, etc.) no longer kill the beacon. A `custom_setjmp`/`custom_longjmp` mechanism catches crashes in the VEH handler and unwinds back to the BOF loader.

- Thread-local `g_bofJmpBuf` saves execution state before BOF entry
- VEH checks `g_bofExecActive` flag  -  if a crash occurs during BOF execution, it performs cleanup and longjmps back
- Crashed BOFs report the exception code back to the operator instead of silently dying
- Files: `bof_loader.cpp`, `AmsiPatch.cpp`, `custom_jmp.cpp`

#### .text Section Protection Fix (Shellcode Builds)
**Critical stability fix.** In `.bin` (shellcode) builds, the stub PE mapper allocates the entire image as RWX. A stray write during initialization corrupts `Pack32()` in `.text`, causing BOF results to be garbled or the beacon to crash.

- `ProtectImageSections()` runs immediately after `ApiLoad()` in shellcode builds
- Walks the PE section table and sets `PAGE_EXECUTE_READ` on all executable, non-writable sections via `NtProtectVirtualMemory`
- Mirrors what the Windows loader does for `.exe` builds  -  closes the RWX gap for sideloaded/shellcode agents
- `g_hImageBase` is saved from `DllMain`'s `hModule` parameter at load time
- Files: `MainAgent.cpp`, `main.cpp`

#### Indirect Syscalls
System calls go through **indirect syscall stubs** resolved at runtime, not through `ntdll.dll` exports directly:

- Syscall numbers resolved dynamically from `ntdll.dll` on disk
- **ARM64 detection**: `IsWow64Process2` check for ARM hosts  -  falls back to `int 2e` gate on ARM Windows where `syscall` instruction isn't available
- Full syscall table covering: `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtFreeVirtualMemory`, `NtCreateThreadEx`, `NtWaitForSingleObject`, `NtClose`, `NtOpenProcess`, and more
- File: `Syscalls.cpp`

#### Compile-Time String Encryption
All string literals in the beacon are XOR-encrypted at compile time in `.rdata` and decrypted on the stack at runtime:

- Template-based `constexpr` encryption  -  zero runtime overhead for key generation
- Stack-allocated decryption buffers prevent strings from appearing in heap dumps
- File: `StrCrypt.h`

### Pre-Built Objects

The `prebuilt_objects/` directory contains cross-compiled `.o` files for all listener types (HTTP, SMB, TCP, DNS) with the .text section protection fix already applied. These are used by the Go build system when compiling extender plugins  -  no MinGW cross-compiler needed on the deployment host.

Protocols covered: `objects_http`, `objects_smb`, `objects_tcp`, `objects_dns`

### SAP NetWeaver C2 Profile

The `config/profile.yaml` includes a SAP NetWeaver Application Server masquerade:

- **404 page**: Full SAP NetWeaver error page with proper styling, SAP logo, and ICM error details
- **HTTP headers**: `Server: SAP NetWeaver Application Server / ABAP 754`, `X-Powered-By`, `SAP-Server: true`
- **Management endpoint**: `/sap/opu/odata/sap/API_BUSINESS_PARTNER`  -  blends with SAP OData traffic
- **Beacon URIs**: SAP OData service endpoints (`/sap/bc/ui5_ui5/...`, `/sap/opu/odata/sap/...`)
- **Request headers**: SAP-specific headers (`sap-client`, `sap-language`, `x-csrf-token`, `DataServiceVersion`)
- **TLS**: TLS 1.2/1.3 only, ECDHE cipher suites, HSTS with preload

### BOF Library (253 BOFs)

**AdaptixBOFs**  -  Organized by tactic:

| Category | Examples |
|---|---|
| `injection` | Thread hijacking, static/dynamic syscall injection |
| `credaccess` | Credential enumeration, Chromium key dump, Windows vault, registry SAM save |
| `kerberos` | Targeted delegation (tgtdeleg) |
| `lateral` | PetitPotam, DCOM lateral movement |
| `privesc` | CertiFried, CMSTPLua UAC bypass |
| `evasion` | Blind event log, silence/enumerate Sysmon, WD toggle, Defender exclusion management, hide files, process sleeper |
| `persistence` | DLL COM/environment hijacking, scheduled tasks, certificate store manipulation |
| `recon` | Enumerate security products, .NET assemblies, RWX memory, WSC, loaded libraries, certificates, scheduled tasks |
| `operatorskit` | Function utility, RDP hijack, cURL, LoadLibrary, lock screen |
| `chromium` | Chromium credential extraction |
| `standalone` | AD spray |

**Extension-Kit**  -  10 packs:

`AD-BOF` `Creds-BOF` `Elevation-BOF` `Execution-BOF` `Injection-BOF` `LateralMovement-BOF` `Postex-BOF` `Process-BOF` `SAL-BOF` `SAR-BOF`

## Deployment

### Prerequisites

- Linux host (Ubuntu/Debian recommended)
- Docker and Docker Compose, **or** Go 1.21+ and build tools
- TLS certificate and key (`server.rsa.crt`, `server.rsa.key`)

### Quick Start

1. Clone this repository:
```bash
git clone https://github.com/v3gahax/AdaptixC2-Sulfer-Build.git
cd AdaptixC2-Sulfer-Build
```

2. Install dependencies:
```bash
bash pre_install_linux_all.sh
```

3. Configure credentials in `config/profile.yaml`:
```yaml
password: "YOUR_TEAMSERVER_PASSWORD"
operators:
  operator1: "YOUR_OPERATOR_PASSWORD"
```

4. Configure your callback domain in `config/listener_template.json`:
```json
{
  "callback": "YOUR_DOMAIN:443"
}
```

5. Generate TLS certificates and place them in the config directory.

6. Build and run:

**Docker:**
```bash
docker compose up -d
```

**Manual:**
```bash
make
./AdaptixServer -c config/profile.yaml
```

### Generating Agents

The management interface runs on port 50050 (default). Connect with the AdaptixClient, create an HTTPS listener, then generate beacon agents.

Shellcode (`.bin`) agents include the .text section protection fix  -  BOFs work in sideloaded/injected contexts without additional patches.

## Architecture

```
AdaptixC2-Sulfer-Build/
|-- AdaptixServer/              # Go server + extender plugins
|   +-- extenders/
|       +-- beacon_agent/
|           +-- src_beacon/
|               +-- beacon/     # Hardened C++ beacon source
|-- AdaptixClient/              # C++ QT GUI client
|-- config/
|   |-- profile.yaml            # Server config + SAP profile
|   |-- listener_template.json  # Listener defaults
|   |-- 404page.html            # SAP NetWeaver 404 page
|   |-- AdaptixBOFs/            # 12 BOF categories + AxScript loader
|   +-- Extension-Kit/          # 10 additional BOF packs
|-- prebuilt_objects/            # Pre-compiled beacon .o files (fixed)
|   |-- objects_http/
|   |-- objects_smb/
|   |-- objects_tcp/
|   +-- objects_dns/
+-- README.md
```

## Upstream

Based on [Adaptix-Framework/AdaptixC2 v1.2](https://github.com/Adaptix-Framework/AdaptixC2). Server, client, listeners, and gopher agent are unmodified. All changes are confined to the beacon agent source, config, and prebuilt objects.

## Legal

This tool is for **authorized security testing and red team operations only**. Unauthorized use is prohibited and may violate applicable laws.
