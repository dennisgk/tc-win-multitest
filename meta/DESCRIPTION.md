Yes. For what you described, I would define this as a **single-process Windows syscall trace container** plus a **user-mode debugger-style tracer executable**.

The executable should run the child process with Windows debugging flags, receive debug events, patch `syscall` sites with `INT3`, read thread context at syscall entry/return, and write a binary trace. Windows explicitly supports debugger event loops around `WaitForDebugEvent`; debug events include process/thread/DLL/exceptions, and the debugger receives process/thread IDs in `DEBUG_EVENT`. `CreateProcess` can start a child under `DEBUG_PROCESS` or `DEBUG_ONLY_THIS_PROCESS`, and the x64 calling convention places the first integer/pointer arguments in `RCX`, `RDX`, `R8`, and `R9` before the syscall stub moves the first arg into `R10`. ([Microsoft Learn][1])

One important correction to the requirement: **no trace file can guarantee a general Linux implementation of every Windows syscall just from one run.** It can, however, save enough information for **deterministic replay** of that captured run and enough decoded/semantic information to help build a compatibility layer. For general syscall reimplementation, you still need hand-written semantic mappings for Windows objects, handles, NT paths, access masks, IO status blocks, registry objects, sections, views, synchronization objects, etc.

Below is the design I would use.

---

# 1. Custom binary trace format: `TCWT v1`

Use extension:

```text
.tcwtrace
```

Name:

```text
TCWT = Trace Capture Windows Trace
```

Scope:

```text
one traced root process
all or selected threads inside that process
optional metadata about child processes, but not full child tracing in v1
```

Design objective:

```text
Capture raw syscall boundary state + decoded arguments + memory snapshots + object metadata,
so another runtime, such as a Linux compatibility/replay layer, can reconstruct what happened.
```

---

# 2. High-level file layout

Use an append-only record stream:

```text
+-----------------------------+
| TCWT_FILE_HEADER            |
+-----------------------------+
| TCWT_RECORD 0               |
+-----------------------------+
| TCWT_RECORD 1               |
+-----------------------------+
| ...                         |
+-----------------------------+
| TCWT_FOOTER                 |
+-----------------------------+
```

This is better than a rigid table format because syscall traces can be large, partially written, and streamed. If the tracer crashes, a reader can still scan valid records until the last good checksum.

---

# 3. Binary conventions

```text
endianness:       little-endian
integer sizes:    fixed-width stdint types
alignment:        record payloads aligned to 8 bytes
strings:          UTF-8 unless explicitly marked UTF-16LE
timestamps:       both QPC ticks and Windows FILETIME
compression:      none in v1, optional per-blob compression later
checksums:        CRC32C per record
hashes:           SHA-256 for important executable modules and large blobs
```

Why both QPC and FILETIME:

```text
QPC = high-resolution ordering/duration
FILETIME = wall-clock correlation
```

---

# 4. File header

```c
#define TCWT_MAGIC 0x54574354u  // "TCWT" little endian

struct TCWT_FILE_HEADER {
    uint32_t magic;                 // TCWT_MAGIC
    uint16_t major_version;          // 1
    uint16_t minor_version;          // 0

    uint16_t header_size;            // sizeof(TCWT_FILE_HEADER)
    uint16_t pointer_size;           // 8 for x64
    uint16_t endian;                 // 1 = little
    uint16_t arch;                   // 1=x64, 2=x86, 3=wow64, 4=arm64

    uint64_t flags;

    uint64_t created_filetime_utc;
    uint64_t qpc_frequency;

    uint64_t record_stream_offset;   // normally sizeof(header)
    uint64_t footer_offset;          // 0 until finalized

    uint8_t  trace_uuid[16];
    uint8_t  reserved[64];
};
```

Header flags:

```c
enum TCWT_FILE_FLAGS : uint64_t {
    TCWT_FLAG_FINALIZED              = 1ull << 0,
    TCWT_FLAG_HAS_MINIDUMP_BLOBS     = 1ull << 1,
    TCWT_FLAG_HAS_FULL_CONTEXTS      = 1ull << 2,
    TCWT_FLAG_HAS_POINTER_SNAPSHOTS  = 1ull << 3,
    TCWT_FLAG_HAS_HANDLE_MODEL       = 1ull << 4,
    TCWT_FLAG_CAPTURED_WIN32U        = 1ull << 5,
    TCWT_FLAG_CAPTURED_DIRECT_SYSCALLS = 1ull << 6
};
```

---

# 5. Record envelope

Every record uses one common envelope:

```c
struct TCWT_RECORD_HEADER {
    uint32_t magic;              // "TREC" = 0x43455254
    uint16_t type;               // TCWT_RECORD_TYPE
    uint16_t flags;

    uint32_t header_size;         // sizeof(TCWT_RECORD_HEADER)
    uint32_t payload_size;        // bytes after this header

    uint64_t sequence_id;         // monotonically increasing global record id
    uint64_t qpc_timestamp;       // when record was emitted

    uint32_t payload_crc32c;      // checksum of payload
    uint32_t header_crc32c;       // checksum of header with this field zeroed
};
```

Record types:

```c
enum TCWT_RECORD_TYPE : uint16_t {
    TCWT_REC_TRACE_BEGIN          = 0x0001,
    TCWT_REC_TRACE_END            = 0x0002,
    TCWT_REC_STRING_TABLE         = 0x0003,

    TCWT_REC_PROCESS_START        = 0x0100,
    TCWT_REC_PROCESS_END          = 0x0101,
    TCWT_REC_THREAD_START         = 0x0110,
    TCWT_REC_THREAD_END           = 0x0111,
    TCWT_REC_MODULE_LOAD          = 0x0120,
    TCWT_REC_MODULE_UNLOAD        = 0x0121,

    TCWT_REC_MEMORY_REGION        = 0x0200,
    TCWT_REC_MEMORY_BLOB          = 0x0201,
    TCWT_REC_MINIDUMP_BLOB        = 0x0202,

    TCWT_REC_SYSCALL_SITE         = 0x0300,
    TCWT_REC_SYSCALL_PROTOTYPE    = 0x0301,
    TCWT_REC_SYSCALL_COMPLETE     = 0x0310,
    TCWT_REC_SYSCALL_UNFINISHED   = 0x0311,

    TCWT_REC_HANDLE_OBSERVED      = 0x0400,
    TCWT_REC_HANDLE_CLOSED        = 0x0401,
    TCWT_REC_OBJECT_OBSERVED      = 0x0410,

    TCWT_REC_EXCEPTION            = 0x0500,
    TCWT_REC_WARNING              = 0x0600,
    TCWT_REC_ERROR                = 0x0601
};
```

---

# 6. Required metadata records

## `TRACE_BEGIN`

Must include:

```text
trace UUID
tracer version
file format version
capture command line
current directory
environment hash
environment block, optional
host computer name hash, optional
user SID hash, optional
Windows version/build
native architecture
tracer architecture
target architecture
QPC frequency
capture policy
```

Do **not** store raw username/computer name by default unless `--privacy raw` is requested.

## `PROCESS_START`

Must include:

```text
PID
parent PID = tracer PID
image path
command line
working directory
creation flags
PE timestamp/checksum
main image SHA-256, optional
initial PEB address, optional
initial TEB address of main thread, optional
```

## `THREAD_START`

Must include:

```text
TID
thread sequence number
start address if available
TEB address if available
creation time
capture policy: captured/ignored
```

## `MODULE_LOAD`

Must include:

```text
module id
base address
image size
module path
PE timestamp
PE checksum
SHA-256 of syscall-relevant code ranges, optional
is_ntdll
is_win32u
is_main_exe
```

Debug events and DLL load events are naturally available through the Windows debugging event model. A debugger uses `WaitForDebugEvent` as the main event source, and `DEBUG_EVENT` carries process/thread identifiers for each event. ([Microsoft Learn][2])

---

# 7. Syscall site record

A syscall site is an executable address containing the actual syscall instruction bytes:

```asm
0F 05
```

Record:

```c
struct TCWT_SYSCALL_SITE {
    uint64_t site_id;

    uint64_t address;
    uint64_t module_id;
    uint64_t module_offset;

    uint32_t syscall_number;
    uint32_t name_sid;          // string table id, 0 if unknown

    uint16_t syscall_namespace; // NT, WIN32K, DIRECT, WOW64
    uint16_t site_kind;         // ntdll_stub, win32u_stub, direct_scan, unknown
    uint16_t confidence;        // 0-100
    uint16_t bytes_len;

    uint8_t  original_bytes[16];
};
```

Namespaces:

```c
enum TCWT_SYSCALL_NAMESPACE : uint16_t {
    TCWT_NS_NTDLL_NATIVE  = 1,
    TCWT_NS_WIN32U_GUI    = 2,
    TCWT_NS_DIRECT        = 3,
    TCWT_NS_WOW64         = 4,
    TCWT_NS_UNKNOWN       = 0xffff
};
```

The tracer should scan executable memory with `VirtualQueryEx` and read bytes with `ReadProcessMemory`; `VirtualQueryEx` reports committed memory-region attributes, including region size and protection, which is what you need to find executable regions safely. ([Microsoft Learn][3])

---

# 8. Syscall prototype record

This stores the decoder schema used at capture time. This is critical because syscall numbers and argument layouts vary by Windows build.

```c
struct TCWT_SYSCALL_PROTOTYPE {
    uint32_t prototype_id;
    uint32_t name_sid;           // "NtReadFile"
    uint32_t return_type_sid;    // "NTSTATUS"
    uint32_t arg_count;
    // followed by TCWT_ARG_PROTOTYPE[arg_count]
};
```

Argument prototype:

```c
struct TCWT_ARG_PROTOTYPE {
    uint32_t name_sid;           // "FileHandle"
    uint32_t type_sid;           // "HANDLE", "PVOID", "PIO_STATUS_BLOCK"
    uint32_t semantic_sid;       // "file_handle", "out_buffer", etc.

    uint16_t index;
    uint16_t direction;          // in/out/inout
    uint16_t location_hint;      // r10, rdx, r8, r9, stack
    uint16_t decode_policy;      // scalar, pointer, buffer, struct, string, handle

    int32_t  size_from_arg;      // index of arg containing size, or -1
    int32_t  count_from_arg;     // index of arg containing count, or -1
};
```

Directions:

```c
enum TCWT_ARG_DIRECTION : uint16_t {
    TCWT_ARG_IN     = 1,
    TCWT_ARG_OUT    = 2,
    TCWT_ARG_INOUT  = 3
};
```

Decode policies:

```c
enum TCWT_DECODE_POLICY : uint16_t {
    TCWT_DEC_SCALAR             = 1,
    TCWT_DEC_POINTER_RAW        = 2,
    TCWT_DEC_BUFFER_BY_SIZE_ARG = 3,
    TCWT_DEC_UNICODE_STRING     = 4,
    TCWT_DEC_OBJECT_ATTRIBUTES  = 5,
    TCWT_DEC_IO_STATUS_BLOCK    = 6,
    TCWT_DEC_CLIENT_ID          = 7,
    TCWT_DEC_HANDLE             = 8,
    TCWT_DEC_STRUCT_BYTES       = 9,
    TCWT_DEC_POINTER_TO_POINTER = 10
};
```

---

# 9. Main syscall-complete record

This is the core record. It should represent one syscall from entry to return.

```c
struct TCWT_SYSCALL_COMPLETE {
    uint64_t call_id;

    uint32_t pid;
    uint32_t tid;

    uint64_t thread_seq;
    uint64_t global_syscall_seq;
    uint64_t per_thread_syscall_seq;

    uint64_t site_id;

    uint16_t arch;
    uint16_t syscall_namespace;
    uint16_t status_kind;        // NTSTATUS, BOOL, ULONG_PTR, UNKNOWN
    uint16_t flags;

    uint32_t syscall_number;
    uint32_t syscall_name_sid;   // 0 if unknown
    uint32_t prototype_id;       // 0 if unknown
    uint32_t arg_count;

    uint64_t qpc_enter;
    uint64_t qpc_exit;
    uint64_t filetime_enter_utc;
    uint64_t filetime_exit_utc;

    uint64_t rip_enter;
    uint64_t rsp_enter;
    uint64_t return_address;

    uint64_t raw_rax_return;
    uint64_t interpreted_status; // same as RAX for NTSTATUS, otherwise raw

    TCWT_CONTEXT_X64 before;
    TCWT_CONTEXT_X64 after;

    TCWT_BLOB_REF stack_before;
    TCWT_BLOB_REF stack_after;

    // followed by TCWT_ARG_CAPTURE[arg_count]
};
```

x64 context:

```c
struct TCWT_CONTEXT_X64 {
    uint64_t rax;
    uint64_t rbx;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t rbp;
    uint64_t rsp;
    uint64_t r8;
    uint64_t r9;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rip;
    uint64_t eflags;
};
```

At the real `syscall` instruction on x64 Windows, the syscall number is in `EAX/RAX`, and the first argument is normally in `R10` because the user-mode stub moves `RCX` to `R10` before executing `syscall`. The standard x64 call ABI still matters because the original user-mode function call uses `RCX`, `RDX`, `R8`, and `R9` for the first four integer/pointer parameters. Thread register state is retrieved and restored through APIs such as `GetThreadContext` and `SetThreadContext`. ([Microsoft Learn][4])

---

# 10. Argument capture encoding

Each argument should store:

```text
raw value before call
decoded value before call
raw value after call, if meaningful
decoded value after call, if meaningful
memory pointed to before call
memory pointed to after call
read errors, if memory was unreadable
semantic tags
```

Struct:

```c
struct TCWT_ARG_CAPTURE {
    uint16_t index;
    uint16_t direction;
    uint16_t location;
    uint16_t value_kind;

    uint32_t name_sid;
    uint32_t type_sid;

    uint64_t raw_value_before;
    uint64_t raw_value_after;

    uint32_t decode_status_before;
    uint32_t decode_status_after;

    TCWT_BLOB_REF decoded_before;
    TCWT_BLOB_REF decoded_after;

    TCWT_BLOB_REF pointee_before;
    TCWT_BLOB_REF pointee_after;
};
```

Locations:

```c
enum TCWT_ARG_LOCATION : uint16_t {
    TCWT_LOC_R10       = 1,
    TCWT_LOC_RDX       = 2,
    TCWT_LOC_R8        = 3,
    TCWT_LOC_R9        = 4,
    TCWT_LOC_STACK     = 5,
    TCWT_LOC_UNKNOWN   = 0xffff
};
```

Value kinds:

```c
enum TCWT_VALUE_KIND : uint16_t {
    TCWT_VAL_UNKNOWN         = 0,
    TCWT_VAL_U64             = 1,
    TCWT_VAL_I64             = 2,
    TCWT_VAL_POINTER         = 3,
    TCWT_VAL_HANDLE          = 4,
    TCWT_VAL_NTSTATUS        = 5,
    TCWT_VAL_FLAGS           = 6,
    TCWT_VAL_ENUM            = 7,
    TCWT_VAL_UTF16_STRING    = 8,
    TCWT_VAL_OBJECT_ATTRS    = 9,
    TCWT_VAL_BUFFER          = 10,
    TCWT_VAL_STRUCT          = 11,
    TCWT_VAL_ARRAY           = 12
};
```

Blob reference:

```c
struct TCWT_BLOB_REF {
    uint64_t blob_id;
    uint64_t offset;
    uint64_t size;
    uint32_t encoding;       // raw, utf8, utf16le, json, struct_tlv
    uint32_t flags;
    uint8_t  sha256[32];
};
```

For decoded values, use small binary TLV payloads, not JSON, for the core format:

```c
struct TCWT_TLV {
    uint16_t tag;
    uint16_t wire_type;
    uint32_t size;
    // followed by size bytes
};
```

But it is acceptable for v1 to store some decoded structures as UTF-8 JSON blobs if you want easier development. The raw registers and memory snapshots are the authoritative source.

---

# 11. Memory blob records

Large argument buffers should not be inlined inside syscall records.

```c
struct TCWT_MEMORY_BLOB {
    uint64_t blob_id;

    uint64_t source_address;      // target virtual address, 0 if not applicable
    uint64_t captured_size;
    uint64_t requested_size;

    uint32_t memory_protect;
    uint32_t memory_state;
    uint32_t memory_type;

    uint32_t read_status;         // 0 success, otherwise GetLastError or NTSTATUS
    uint32_t compression;         // 0 none in v1

    uint8_t  sha256[32];

    // followed by captured_size bytes
};
```

Use this for:

```text
stack windows
PVOID buffers
UNICODE_STRING buffers
OBJECT_ATTRIBUTES.ObjectName
IO_STATUS_BLOCK
CLIENT_ID
SECURITY_DESCRIPTOR, if readable
OBJECT_ATTRIBUTES.SecurityDescriptor, if readable
```

---

# 12. Handle and object records

This is mandatory for Linux reconstruction.

Windows handles are process-local integers. A Linux reimplementation needs an object graph.

Handle observed:

```c
struct TCWT_HANDLE_OBSERVED {
    uint64_t object_id;
    uint64_t call_id;

    uint32_t pid;
    uint32_t tid;

    uint64_t handle_value;

    uint32_t object_type_sid;     // "File", "Section", "Event", etc.
    uint32_t nt_name_sid;         // "\Device\HarddiskVolume...\x"
    uint32_t dos_name_sid;        // "C:\..."
    uint32_t semantic_sid;        // file, registry_key, section, process, thread

    uint32_t granted_access;
    uint32_t attributes;
    uint32_t create_options;
    uint32_t share_access;
};
```

Handle closed:

```c
struct TCWT_HANDLE_CLOSED {
    uint64_t object_id;
    uint64_t call_id;
    uint64_t handle_value;
    uint32_t pid;
    uint32_t tid;
};
```

Object types to model:

```text
File
Directory
Section
Process
Thread
Event
Mutant
Semaphore
Timer
Key
ALPC Port
IoCompletion
Token
Job
Unknown
```

For replay, handle/object records are as important as individual syscall records.

---

# 13. Linux reconstruction contract

The trace should support two downstream modes.

## Mode A: deterministic replay

A Linux runner replays the captured execution’s syscall results:

```text
same syscall sequence
same decoded arguments
same return values
same output buffers
same handle mappings
same timing if requested
```

This is achievable if your trace contains:

```text
full syscall order
per-thread order
entry register context
exit register context
return value
all out/inout memory buffers
stack snapshots
handle/object lifecycle
file read/write buffers
module map
initial command line/environment/cwd
exceptions
thread creation/destruction
```

## Mode B: semantic reimplementation

A Linux compatibility layer maps Windows syscalls to Linux behavior:

```text
NtCreateFile       -> open/openat/stat/path translation
NtReadFile         -> read/pread/io_uring/etc.
NtWriteFile        -> write/pwrite
NtAllocateVirtualMemory -> mmap/mprotect bookkeeping
NtCreateSection    -> mmap/shared memory/file mapping model
NtMapViewOfSection -> mmap view model
NtCreateThreadEx   -> pthread/clone wrapper
NtWaitForSingleObject -> futex/event abstraction
```

This is not fully derivable from the trace. The trace helps validate and fill behavior, but you need a separate semantic syscall model.

So the strongest correct requirement is:

```text
The trace format must contain all observed raw and decoded syscall boundary data needed
to deterministically replay the captured run and to inform a Linux compatibility layer.
```

---

# 14. CLI design for `tc-win-multitest.exe`

The tracer should support subcommands:

```powershell
tc-win-multitest trace [options] -- <child.exe> [child args...]

tc-win-multitest inspect --in trace.tcwtrace [options]

tc-win-multitest validate --in trace.tcwtrace
```

Main trace command:

```powershell
tc-win-multitest trace ^
  --out out.tcwtrace ^
  --syscalls 0x00-0x200,NtCreateFile,NtReadFile,NtWriteFile ^
  --capture-sites ntdll,win32u,direct ^
  --threads all ^
  --timeout-sec 10 ^
  --kill-on-timeout ^
  --decode-level deep ^
  --snapshot pointer-args ^
  --max-blob-bytes 1048576 ^
  --stack-bytes 512 ^
  --cwd C:\test ^
  --privacy hash ^
  -- notepad.exe
```

Recommended options:

```text
--out <path>
    Required. Output .tcwtrace path.

--syscalls <spec>
    all
    0x50
    0x10-0x80
    0x10,0x20,0x30
    NtCreateFile,NtReadFile
    mixed forms allowed.

--max-syscall <number>
    Convenience alias for --syscalls 0-<number>.

--capture-sites <list>
    ntdll
    win32u
    direct
    all
    Default: ntdll,win32u.

--threads <policy>
    all
    main
    tid:<id>,<id>
    Default: all.

--timeout-sec <seconds>
    Stop tracing after N seconds.

--timeout-ms <milliseconds>
    Same, finer granularity.

--kill-on-timeout
    Terminate child if timeout expires.

--detach-on-timeout
    Detach and let child continue. Mutually exclusive with --kill-on-timeout.

--max-events <n>
    Stop after N captured syscalls.

--decode-level <level>
    raw
    known
    deep
    Default: known.

--arg-db <path>
    Optional syscall prototype database.

--snapshot <policy>
    none
    pointer-args
    pointer-args-and-stack
    full-start
    full-exit
    Default: pointer-args-and-stack.

--max-blob-bytes <n>
    Maximum bytes to capture from any one pointer buffer.

--stack-bytes <n>
    Bytes around RSP to snapshot before/after syscall.

--capture-handles
    Enable handle/object lifecycle modeling.

--capture-modules
    Save module load/unload records.

--hash-modules
    SHA-256 hash module code ranges.

--minidump <policy>
    none
    start
    exit
    exception
    start,exit
    Optional. Embed minidump as TCWT_REC_MINIDUMP_BLOB.

--privacy <policy>
    raw
    hash
    redact
    Default: hash.

--cwd <dir>
    Working directory for child.

--env KEY=VALUE
    Add or override environment variable.

--stdin <path>
--stdout <path>
--stderr <path>
    Redirect child standard handles.

--suspended-start
    Create child suspended, install breakpoints, then resume.

--verbose
--quiet
--log <path>
    Tracer diagnostic logging.

--
    End of tracer options. Everything after this is the child command line.
```

Optional minidumps can be useful for state reconstruction; Microsoft’s `MiniDumpWriteDump` writes process dump information without saving the whole process address space by default, and its dump type controls what information is included. ([Microsoft Learn][5])

---

# 15. Codex prompt

Paste this into Codex.

```text
Build a Windows x64 C++20 command-line program named tc-win-multitest.exe.

Goal:
Create a user-mode syscall tracing tool that launches one child process as a debuggee, captures selected Windows syscalls made by that process, decodes arguments when possible, captures before/after pointer buffers, captures return values, and writes everything to a custom binary .tcwtrace file.

Do not build a kernel driver. Do not inject into unrelated processes. Do not implement stealth, evasion, persistence, credential dumping, or bypass behavior. The tool is for controlled tracing of a child process launched by this program.

Target platform:
- Windows 10/11 x64
- MSVC command-line build
- C++20
- No Visual Studio IDE required
- Use Windows SDK APIs directly
- Prefer no third-party dependencies for v1

Output binary:
- tc-win-multitest.exe

Build:
Create a build.bat that works from a Visual Studio Developer Command Prompt:
    cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tc-win-multitest.exe src\*.cpp /link /DEBUG Dbghelp.lib

Also create a clean.bat that deletes generated .obj, .pdb, .ilk, .exe files.

Program subcommands:
1. trace
2. inspect
3. validate

Main usage:
    tc-win-multitest trace [options] -- <child.exe> [child args...]

Required trace option:
    --out <path>

Trace options:
    --syscalls <spec>
        Accept:
          all
          decimal number
          hex number like 0x55
          range like 0x10-0x80
          comma-separated list
          syscall names like NtCreateFile,NtReadFile
          mixed list like 0x10-0x20,NtWriteFile
        Default: all

    --max-syscall <number>
        Alias for --syscalls 0-<number>.

    --capture-sites <list>
        Values:
          ntdll
          win32u
          direct
          all
        Default: ntdll,win32u

    --threads <policy>
        Values:
          all
          main
          tid:<id>,<id>
        Default: all

    --timeout-sec <seconds>
    --timeout-ms <milliseconds>
    --kill-on-timeout
    --detach-on-timeout
    --max-events <n>

    --decode-level <level>
        raw
        known
        deep
        Default: known

    --arg-db <path>
        Optional JSON or simple text syscall prototype database.
        v1 must still work without it using a minimal built-in prototype table.

    --snapshot <policy>
        none
        pointer-args
        pointer-args-and-stack
        full-start
        full-exit
        Default: pointer-args-and-stack

    --max-blob-bytes <n>
        Default: 1048576

    --stack-bytes <n>
        Default: 512

    --capture-handles
    --capture-modules
    --hash-modules

    --minidump <policy>
        none
        start
        exit
        exception
        start,exit
        Default: none

    --privacy <policy>
        raw
        hash
        redact
        Default: hash

    --cwd <dir>
    --env KEY=VALUE
    --stdin <path>
    --stdout <path>
    --stderr <path>

    --suspended-start
    --verbose
    --quiet
    --log <path>

    --
        End of tracer options. Remaining tokens form the child command line.

Inspect usage:
    tc-win-multitest inspect --in trace.tcwtrace [--limit n] [--syscalls spec] [--thread tid] [--json]

Validate usage:
    tc-win-multitest validate --in trace.tcwtrace

Core implementation requirements:

1. Launch child process
- Use CreateProcessW.
- Use DEBUG_ONLY_THIS_PROCESS by default.
- If future child-process following is added, use DEBUG_PROCESS, but v1 should focus on the single launched child.
- Support cwd, env overrides, and standard handle redirection.
- Support suspended start if requested.

2. Debugger loop
- Implement a proper WaitForDebugEvent / ContinueDebugEvent loop.
- Handle:
  CREATE_PROCESS_DEBUG_EVENT
  EXIT_PROCESS_DEBUG_EVENT
  CREATE_THREAD_DEBUG_EVENT
  EXIT_THREAD_DEBUG_EVENT
  LOAD_DLL_DEBUG_EVENT
  UNLOAD_DLL_DEBUG_EVENT
  EXCEPTION_DEBUG_EVENT
  OUTPUT_DEBUG_STRING_EVENT, optional
- Track process handle, thread handles, TIDs, module loads, and main thread.
- Maintain per-thread state.

3. Syscall site discovery
- For ntdll and win32u capture:
  - On module load, detect ntdll.dll and win32u.dll.
  - Read their executable code regions from the child process.
  - Parse exported Nt*/Zw* stubs where possible.
  - Detect the byte pattern:
        4C 8B D1          mov r10, rcx
        B8 xx xx xx xx    mov eax, syscall_number
        0F 05             syscall
        C3                ret
  - Register the address of the actual 0F 05 instruction as a syscall site.
- For direct capture:
  - Scan committed executable memory regions with VirtualQueryEx.
  - Read memory with ReadProcessMemory.
  - Find 0F 05.
  - Prefer simple validation around the bytes:
        nearby mov eax, imm32
        optional mov r10, rcx
  - Mark uncertain sites as direct/unknown with lower confidence.
- Record every discovered site in TCWT_REC_SYSCALL_SITE.

4. Breakpoints
- Use software INT3 breakpoints.
- Replace the first byte of the syscall instruction, 0F, with CC.
- Store original byte.
- On breakpoint exception:
  - Adjust RIP back to the syscall address.
  - Restore original byte 0F.
  - FlushInstructionCache.
  - Read full x64 CONTEXT with GetThreadContext.
  - Determine syscall number from RAX/EAX.
  - Determine first four syscall arguments using:
        arg0 = R10
        arg1 = RDX
        arg2 = R8
        arg3 = R9
    Additional args should be read from the user stack according to the decoded prototype.
  - If syscall filter rejects this syscall, single-step it and reinstall the breakpoint without writing a syscall event.
  - If accepted, capture entry state and input/inout pointer memory.
  - Enable trap flag for single-step.
  - Continue debug event.
- On single-step exception:
  - Confirm it corresponds to a pending syscall single-step.
  - Read full x64 CONTEXT again.
  - RAX is the raw return value.
  - Capture output/inout pointer memory.
  - Write TCWT_REC_SYSCALL_COMPLETE.
  - Reinstall INT3 breakpoint at the syscall site.
  - FlushInstructionCache.
  - Clear pending syscall state for that thread.
- To reduce races:
  - v1 may rely on debug-event suspension semantics, but structure the code so thread suspension around patch/single-step can be added later.
  - Correctness is more important than speed.

5. Argument decoding
- Always save raw context and raw argument slots.
- Implement a minimal prototype database for at least:
    NtClose
    NtCreateFile
    NtOpenFile
    NtReadFile
    NtWriteFile
    NtQueryInformationFile
    NtSetInformationFile
    NtAllocateVirtualMemory
    NtFreeVirtualMemory
    NtProtectVirtualMemory
    NtCreateSection
    NtMapViewOfSection
    NtUnmapViewOfSection
    NtCreateThreadEx
    NtWaitForSingleObject
    NtWaitForMultipleObjects
    NtDelayExecution
    NtQuerySystemTime
    NtQueryPerformanceCounter
- For unknown syscalls:
    save raw registers
    save stack window
    save syscall number
    save site/module/name if available
    mark prototype_id = 0
- Decoders should support:
    scalar u64/i64
    HANDLE
    NTSTATUS
    PVOID
    pointer-to-buffer with size from another arg
    UNICODE_STRING
    OBJECT_ATTRIBUTES
    IO_STATUS_BLOCK
    CLIENT_ID
    pointer-to-pointer
- For pointers:
    read memory with ReadProcessMemory
    cap size by --max-blob-bytes
    record failures with GetLastError
    store before and after snapshots where applicable

6. Handle/object modeling
- If --capture-handles is set:
  - Track handles returned by create/open syscalls.
  - Record TCWT_REC_HANDLE_OBSERVED.
  - Record TCWT_REC_HANDLE_CLOSED on NtClose.
  - Try to attach semantic object info from decoded OBJECT_ATTRIBUTES and known syscall type.
  - Do not require kernel-only APIs.
  - Mark unresolved names/types as unknown.

7. TCWT binary writer
Implement the custom binary format TCWT v1.

File header:
    magic = "TCWT"
    major_version = 1
    minor_version = 0
    pointer_size = 8
    endian = little
    arch = x64
    qpc_frequency
    trace_uuid
    footer_offset initially 0

Record envelope:
    magic = "TREC"
    type
    flags
    header_size
    payload_size
    sequence_id
    qpc_timestamp
    payload_crc32c
    header_crc32c

Required record types:
    TRACE_BEGIN
    TRACE_END
    PROCESS_START
    PROCESS_END
    THREAD_START
    THREAD_END
    MODULE_LOAD
    MODULE_UNLOAD
    MEMORY_BLOB
    SYSCALL_SITE
    SYSCALL_PROTOTYPE
    SYSCALL_COMPLETE
    SYSCALL_UNFINISHED
    HANDLE_OBSERVED
    HANDLE_CLOSED
    EXCEPTION
    WARNING
    ERROR

Use little-endian fixed-width fields.
Align payloads to 8 bytes.
Use CRC32C or a clearly named CRC32 fallback if CRC32C is not implemented.
A trace reader must be able to scan records even if the file was not finalized.

8. TCWT syscall-complete payload
Each syscall-complete record must include:
    call_id
    pid
    tid
    global syscall sequence
    per-thread syscall sequence
    site_id
    architecture
    syscall namespace
    syscall number
    syscall name string id, if known
    prototype id, if known
    QPC enter
    QPC exit
    FILETIME enter UTC
    FILETIME exit UTC
    RIP/RSP at entry
    return address
    raw RAX return
    interpreted status if known
    full x64 GPR context before
    full x64 GPR context after
    stack_before blob ref
    stack_after blob ref
    argument capture array

Each argument capture must include:
    index
    direction
    location
    value kind
    name string id
    type string id
    raw value before
    raw value after
    decode status before
    decode status after
    decoded_before blob ref
    decoded_after blob ref
    pointee_before blob ref
    pointee_after blob ref

9. Inspect mode
- Open .tcwtrace.
- Validate header.
- Iterate records.
- Print:
    trace metadata
    process metadata
    module list
    syscall count by name/number
    first N syscall events
- If --json is passed, output newline-delimited JSON summaries.
- Do not need to dump full blobs unless --verbose.

10. Validate mode
- Verify file header.
- Iterate records.
- Check record magic, sizes, alignment, CRCs.
- Report counts and first error offset.
- Exit 0 if valid, nonzero if invalid.

11. Privacy and safety
- The trace can contain sensitive memory, file paths, command lines, and buffers.
- Default --privacy hash should hash machine/user identifiers.
- --privacy redact should avoid storing raw environment blocks and raw paths where possible.
- Do not silently capture unrelated processes.
- Do not attach to arbitrary PID in v1.
- Do not attempt to bypass protected processes or anti-debugging.

12. Error handling
- Every Windows API failure should be reported in an ERROR or WARNING record where relevant.
- The tracer should avoid crashing if ReadProcessMemory fails.
- Unknown syscalls must still be recorded in raw form.
- If the child exits while a syscall is pending, write SYSCALL_UNFINISHED.

13. Test targets
Create small test programs under tests/:
- test_file_io.cpp:
    opens a temp file, writes bytes, reads bytes, closes it.
- test_memory.cpp:
    allocates memory, changes protection, frees memory.
- test_threads.cpp:
    creates a thread and waits for it.
Build them with MSVC command line.

Acceptance tests:
- Running:
    tc-win-multitest trace --out fileio.tcwtrace --syscalls NtCreateFile,NtWriteFile,NtReadFile,NtClose -- tests\test_file_io.exe
  should produce a valid .tcwtrace.
- validate should pass.
- inspect should show syscall records with names where known.
- NtWriteFile should include the buffer contents before the syscall.
- NtReadFile should include the buffer contents after the syscall.
- NtClose should create a handle closed record when handle capture is enabled.
- Unknown syscalls should still have raw context records.

14. Project layout
Use this layout:
    tc-win-multitest/
      build.bat
      clean.bat
      README.md
      src/
        main.cpp
        cli.h
        cli.cpp
        win_debugger.h
        win_debugger.cpp
        breakpoints.h
        breakpoints.cpp
        syscall_sites.h
        syscall_sites.cpp
        syscall_filter.h
        syscall_filter.cpp
        prototypes.h
        prototypes.cpp
        decoder.h
        decoder.cpp
        memory_reader.h
        memory_reader.cpp
        tcwt_format.h
        tcwt_writer.h
        tcwt_writer.cpp
        tcwt_reader.h
        tcwt_reader.cpp
        crc32.h
        crc32.cpp
        util.h
        util.cpp
      tests/
        test_file_io.cpp
        test_memory.cpp
        test_threads.cpp

15. README
Document:
- What the tool does
- Limitations
- Build instructions
- Example commands
- TCWT format overview
- Warning that traces may contain sensitive data
- Explanation that Linux reconstruction from this format supports deterministic replay of captured runs, while general Windows syscall reimplementation still requires semantic syscall models.

Deliver complete source code, build scripts, and README.
```

---

# 16. First practical milestone

For the first implementation, do not try to decode every syscall. Build this order:

```text
1. Launch child under debugger.
2. Log process/thread/module events.
3. Find ntdll syscall sites.
4. INT3 break on actual 0F 05.
5. Capture syscall number + raw registers + RAX return.
6. Write valid TCWT records.
7. Add stack snapshots.
8. Add known prototype decoding.
9. Add pointer before/after snapshots.
10. Add handle/object modeling.
11. Add win32u.
12. Add direct syscall scan.
```

That gives you a working tracer early, then expands toward Linux-replay usefulness.

[1]: https://learn.microsoft.com/en-us/windows/win32/debug/debugging-events?utm_source=chatgpt.com "Debugging Events - Win32 apps"
[2]: https://learn.microsoft.com/en-us/windows/win32/debug/writing-the-debugger-s-main-loop?utm_source=chatgpt.com "Writing the Debugger's Main Loop - Win32 apps"
[3]: https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex?utm_source=chatgpt.com "VirtualQueryEx function (memoryapi.h) - Win32 apps"
[4]: https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170&utm_source=chatgpt.com "x64 Calling Convention"
[5]: https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump?utm_source=chatgpt.com "MiniDumpWriteDump function (minidumpapiset.h)"