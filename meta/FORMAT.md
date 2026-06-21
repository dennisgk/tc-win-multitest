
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
checksums:        CRC/checksum fields for integrity; values themselves are stored raw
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
    TCWT_REC_DECODED_VALUE        = 0x0203,

    TCWT_REC_SYSCALL_SITE         = 0x0300,
    TCWT_REC_SYSCALL_PROTOTYPE    = 0x0301,
    TCWT_REC_ARG_DB_SOURCE        = 0x0302,
    TCWT_REC_BREAKPOINT_STATE     = 0x0303,
    TCWT_REC_SYSCALL_COMPLETE     = 0x0310,
    TCWT_REC_SYSCALL_UNFINISHED   = 0x0311,

    TCWT_REC_HANDLE_OBSERVED      = 0x0400,
    TCWT_REC_HANDLE_CLOSED        = 0x0401,
    TCWT_REC_OBJECT_OBSERVED      = 0x0410,
    TCWT_REC_PATH_OBSERVED        = 0x0411,
    TCWT_REC_SEMANTIC_GAP         = 0x0412,
    TCWT_REC_OBJECT_RELATION      = 0x0413,
    TCWT_REC_PATH_TRANSLATION     = 0x0414,
    TCWT_REC_ACCESS_DECISION      = 0x0415,
    TCWT_REC_REPLAY_SYSCALL_RESULT = 0x0420,
    TCWT_REC_REPLAY_HANDLE_MAP    = 0x0421,
    TCWT_REC_REPLAY_MEMORY_EFFECT = 0x0422,
    TCWT_REC_REPLAY_FILE_EFFECT   = 0x0423,
    TCWT_REC_REPLAY_REGISTRY_EFFECT = 0x0424,
    TCWT_REC_REPLAY_WAIT_EFFECT   = 0x0425,
    TCWT_REC_MODEL_REQUIRED       = 0x0430,
    TCWT_REC_REPLAY_READINESS     = 0x0431,
    TCWT_REC_MODULE_SNAPSHOT      = 0x0440,
    TCWT_REC_SYSCALL_MODULE_CONTEXT = 0x0441,
    TCWT_REC_MEMORY_WRITE         = 0x0442,
    TCWT_REC_HANDLE_TABLE_SNAPSHOT = 0x0443,
    TCWT_REC_THREAD_TIMELINE      = 0x0444,
    TCWT_REC_PROCESS_STATE_SNAPSHOT = 0x0445,
    TCWT_REC_TRANSITION_EVENT     = 0x0446,
    TCWT_REC_PRE_SYSCALL_TRACE_BEGIN = 0x0447,
    TCWT_REC_PRE_SYSCALL_TRACE_STEP = 0x0448,
    TCWT_REC_PRE_SYSCALL_TRACE_END = 0x0449,
    TCWT_REC_PRE_SYSCALL_MEMORY_WRITE = 0x044a,
    TCWT_REC_BETWEEN_SYSCALL_TRACE_BEGIN = 0x044b,
    TCWT_REC_BETWEEN_SYSCALL_TRACE_STEP = 0x044c,
    TCWT_REC_BETWEEN_SYSCALL_TRACE_END = 0x044d,
    TCWT_REC_BETWEEN_SYSCALL_MEMORY_WRITE = 0x044e,
    TCWT_REC_BETWEEN_SYSCALL_MEMORY_ACCESS = 0x044f,
    TCWT_REC_BETWEEN_SYSCALL_POINTER_BLOB = 0x0450,
    TCWT_REC_BETWEEN_SYSCALL_LIVE_CONTEXT = 0x0451,
    TCWT_REC_DECISION_CALL_STACK = 0x0460,
    TCWT_REC_DECISION_BRANCH = 0x0461,
    TCWT_REC_DECISION_RIP_WINDOW = 0x0462,
    TCWT_REC_HEAP_SNAPSHOT_FIELD = 0x0463,
    TCWT_REC_HEAP_FIELD_EVENT = 0x0464,
    TCWT_REC_HEAP_WRITE_EVENT = 0x0465,
    TCWT_REC_OBJECT_INSTANCE = 0x0466,
    TCWT_REC_OBJECT_FIELD_EVENT = 0x0467,
    TCWT_REC_HANDLE_STATE = 0x0468,
    TCWT_REC_HANDLE_EVENT = 0x0469,
    TCWT_REC_LOADER_STATE = 0x046a,
    TCWT_REC_LOADER_WRITE_EVENT = 0x046b,
    TCWT_REC_HELPER_CHAIN = 0x046c,
    TCWT_REC_HELPER_ALLOC_CONTEXT = 0x046d,
    TCWT_REC_POINTER_SEMANTIC = 0x046e,
    TCWT_REC_RECOGNIZED_STRUCTURE = 0x046f,
    TCWT_REC_WRITE_PROVENANCE = 0x0470,
    TCWT_REC_DECISION_HOTSPOT = 0x0471,
    TCWT_REC_BARRIER_FOCUS_LINK = 0x0472,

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
environment block, optional
host computer name, optional
user SID, optional
Windows version/build
native architecture
tracer architecture
target architecture
QPC frequency
capture policy
```

This secure-context format stores raw values needed by replay tooling. Sensitive traces should be protected operationally.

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
main image module id/base/range metadata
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
syscall-relevant code range metadata, optional
is_ntdll
is_win32u
is_main_exe
```

## Semantic records added for replay modeling

These records are fixed-width little-endian payloads. Each begins with:

```c
uint16_t version;       // 1
uint16_t header_size;   // sizeof(payload struct)
uint32_t flags32;       // record-specific extension flags, 0 for v1
```

### `OBJECT_OBSERVED`

```c
struct TCWT_OBJECT_OBSERVED {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags32;
    uint64_t object_id;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t handle_value;
    uint32_t object_type_sid;
    uint32_t kernel_name_sid;
    uint32_t semantic_sid;
    uint32_t source_sid;
    uint32_t granted_access;
    uint32_t attributes;
    uint64_t flags;
};
```

Purpose: records a process-local handle value mapped to a trace object id, including duplicated-handle type/name information when user-mode `NtQueryObject` can resolve it.

### `PATH_OBSERVED`

```c
struct TCWT_PATH_OBSERVED {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags32;
    uint64_t path_id;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t nt_path_sid;
    uint32_t dos_path_sid;
    uint32_t root_path_sid;
    uint32_t semantic_sid;
    uint32_t source_sid;
    uint32_t flags;
};
```

Purpose: preserves paths read from `OBJECT_ATTRIBUTES`, `UNICODE_STRING`, and root-directory handle context.

### `SEMANTIC_GAP`

```c
struct TCWT_SEMANTIC_GAP {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags32;
    uint64_t call_id;
    uint32_t syscall_number;
    uint32_t syscall_name_sid;
    uint32_t reason_sid;
    uint32_t required_model_sid;
    uint64_t flags;
};
```

Purpose: marks places where raw syscall data was captured but a Linux compatibility layer still needs an explicit semantic model.

### `OBJECT_RELATION`

```c
struct TCWT_OBJECT_RELATION {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags32;
    uint64_t relation_id;
    uint64_t call_id;
    uint64_t subject_object_id;
    uint64_t object_object_id;
    uint64_t subject_handle_value;
    uint64_t object_handle_value;
    uint32_t pid;
    uint32_t tid;
    uint32_t relation_type_sid;
    uint32_t source_sid;
};
```

Purpose: records object graph edges such as `section-from-file`, `thread-in-process`, `handle-duplicate-of`, `root-directory-context`, and lifecycle events.

### `PATH_TRANSLATION`

```c
struct TCWT_PATH_TRANSLATION {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags32;
    uint64_t path_id;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t nt_path_sid;
    uint32_t dos_path_sid;
    uint32_t device_path_sid;
    uint32_t normalized_replay_path_sid;
    uint32_t source_sid;
    uint32_t flags;
};
```

Purpose: stores observed NT path, DOS path, device path, and normalized replay path candidates.

### `ACCESS_DECISION`

```c
struct TCWT_ACCESS_DECISION {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags32;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t syscall_name_sid;
    uint32_t semantic_sid;
    uint64_t handle_value;
    uint64_t object_id;
    uint32_t desired_access;
    uint32_t granted_access;
    uint32_t share_access;
    uint32_t create_disposition;
    uint32_t create_options;
    uint32_t attributes;
    uint64_t status;
};
```

Purpose: preserves access-mask, share-mode, disposition, option, attribute, and status information needed by file/registry/object replay.

### `ARG_DB_SOURCE`

```c
struct TCWT_ARG_DB_SOURCE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint32_t path_sid;
    uint32_t format_sid;     // "builtin", "text", or "json"
    uint64_t file_size;
    uint8_t  reserved_zero[32];  // formerly checksum; zero in secure-context raw traces
};
```

Purpose: records the prototype database source used during capture. The current secure-context writer does not hash this source; the reserved field is zero.

### `DECODED_VALUE`

```c
struct TCWT_DECODED_VALUE {
    uint16_t version;
    uint16_t header_size;
    uint16_t value_kind;
    uint16_t decode_policy;
    uint64_t call_id;
    uint16_t arg_index;
    uint16_t stage;       // 1=entry, 2=exit
    uint32_t status;
    uint64_t source_address;
    uint64_t source_size;
    uint32_t type_sid;
    uint32_t name_sid;
    uint32_t tlv_encoding; // 1=binary TLV
    uint32_t tlv_size;
    // followed by TCWT_TLV entries
};

struct TCWT_TLV_HEADER {
    uint16_t tag;
    uint16_t wire_type; // 1=u64, 2=i64, 3=utf8, 4=bytes
    uint32_t size;
};
```

Purpose: stores structured decoded values for common pointer-backed arguments. The raw pointee blob remains authoritative.

### `BREAKPOINT_STATE`

```c
struct TCWT_BREAKPOINT_STATE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t site_id;
    uint64_t address;
    uint32_t action_sid; // install, restore, reinstall
    uint32_t status;
};
```

Purpose: records software breakpoint patch state transitions for trace auditability.

Debug events and DLL load events are naturally available through the Windows debugging event model. A debugger uses `WaitForDebugEvent` as the main event source, and `DEBUG_EVENT` carries process/thread identifiers for each event. ([Microsoft Learn][2])

### Replay and Linux-compatibility records

The replay records are summaries derived from syscall captures. They do not replace `SYSCALL_COMPLETE`; they give a replay engine stable object ids, canonical status strings, effect kinds, and blob ids without re-decoding every raw argument.

```c
struct TCWT_REPLAY_SYSCALL_RESULT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t syscall_number;
    uint32_t syscall_name_sid;
    uint32_t semantic_sid;
    uint32_t canonical_status_sid;
    uint64_t raw_return;
    uint64_t replay_return;
    uint64_t output_blob_id;
};

struct TCWT_REPLAY_HANDLE_MAP {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t handle_value;
    uint64_t object_id;
    uint32_t object_type_sid;
    uint32_t semantic_sid;
};

struct TCWT_REPLAY_MEMORY_EFFECT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t syscall_name_sid;
    uint32_t effect_sid;      // allocate, free, protect, map-view, unmap-view
    uint64_t base_address;
    uint64_t size;
    uint32_t old_protect;
    uint32_t new_protect;
    uint64_t status;
};

struct TCWT_REPLAY_FILE_EFFECT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t syscall_name_sid;
    uint32_t effect_sid;      // create, open, read, write, query-info, set-info
    uint64_t object_id;
    uint64_t handle_value;
    uint64_t offset;
    uint64_t size;
    uint64_t blob_id;
    uint64_t status;
};

struct TCWT_REPLAY_REGISTRY_EFFECT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t syscall_name_sid;
    uint32_t effect_sid;      // open-key, create-key, query-value, set-value
    uint64_t object_id;
    uint64_t handle_value;
    uint32_t value_name_sid;
    uint64_t data_blob_id;
    uint64_t status;
};

struct TCWT_REPLAY_WAIT_EFFECT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t syscall_name_sid;
    uint32_t effect_sid;      // satisfied, wait-status
    uint64_t handle_value;
    uint64_t object_id;
    uint64_t timeout_ptr;
    uint64_t status;
};

struct TCWT_MODEL_REQUIRED {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t syscall_number;
    uint32_t syscall_name_sid;
    uint32_t subsystem_sid;       // file, registry, memory, process, thread, sync, time, alpc, gui_win32k, security, unknown
    uint32_t required_model_sid;
    uint32_t reason_sid;
    uint32_t readiness_sid;       // missing-model
};

struct TCWT_REPLAY_READINESS {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint32_t subsystem_sid;
    uint32_t readiness_sid;       // ready, partial
    uint32_t supported_count;
    uint32_t gap_count;
    uint32_t syscall_count;
    uint32_t reserved;
};
```

`MODEL_REQUIRED` is emitted for each observed syscall that the tracer cannot model semantically enough for deterministic Linux-side replay. `REPLAY_READINESS` summarizes support and gaps by subsystem at trace end.

### Runtime-driving records

These records support an H5-driven guest runtime that must restore exact state at syscall boundaries.

```c
struct TCWT_MODULE_SNAPSHOT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t module_count;
    uint32_t reason_sid;
    // followed by TCWT_MODULE_SNAPSHOT_ENTRY[module_count]
};

struct TCWT_MODULE_SNAPSHOT_ENTRY {
    uint64_t module_id;
    uint64_t base;
    uint64_t size;
    uint64_t load_sequence;
    uint64_t unload_sequence;
    uint32_t path_sid;
    uint32_t flags;
};

struct TCWT_SYSCALL_MODULE_CONTEXT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t entry_rip;
    uint64_t return_rip;
    uint64_t entry_module_id;
    uint64_t entry_module_base;
    uint64_t entry_module_offset;
    uint64_t return_module_id;
    uint64_t return_module_base;
    uint64_t return_module_offset;
    uint32_t entry_module_path_sid;
    uint32_t return_module_path_sid;
};

struct TCWT_MEMORY_WRITE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t destination_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint32_t source_sid;
    uint32_t kind_sid;
    uint32_t old_protect;
    uint32_t new_protect;
};

struct TCWT_HANDLE_TABLE_SNAPSHOT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t handle_count;
    uint32_t reason_sid;
    // followed by TCWT_HANDLE_TABLE_ENTRY[handle_count]
};

struct TCWT_HANDLE_TABLE_ENTRY {
    uint64_t handle_value;
    uint64_t object_id;
    uint32_t object_type_sid;
    uint32_t semantic_sid;
    uint64_t flags;
};

struct TCWT_THREAD_TIMELINE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t event_id;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t thread_seq;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint32_t event_sid;
    uint32_t detail_sid;
};

struct TCWT_PROCESS_STATE_SNAPSHOT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t peb_address;
    uint64_t teb_address;
    uint64_t stack_base;
    uint64_t stack_limit;
    uint64_t process_parameters;
    uint64_t peb_blob_id;
    uint64_t teb_blob_id;
    uint32_t reason_sid;
    uint32_t status;
};

struct TCWT_TRANSITION_EVENT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t event_id;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t rip;
    uint64_t target;
    uint32_t kind_sid;
    uint32_t detail_sid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
};
```

`MEMORY_WRITE` records point to before/after `MEMORY_BLOB` ids. The blob records contain the raw bytes. Stack writes use `source="stack"` and pointer writes use the argument name as `source`.

### Pre-syscall execution trace records

These records capture execution from the main EXE entry point until the first observed syscall-site breakpoint. They are intended to preserve startup control flow before the first syscall boundary, including RIP transitions, full GPR register snapshots, stack snapshots, and observed stack memory changes.

The tracer installs a temporary breakpoint at the main image entry point, restores it when hit, enables x64 trap-flag single stepping on the entry thread, and stops this section when the next syscall-site breakpoint is hit. The first syscall is independent of the `--syscalls` event filter because discovered syscall sites are patched first and filtering is applied later when writing `SYSCALL_COMPLETE`.

```c
struct TCWT_PRE_SYSCALL_TRACE_BEGIN {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t exe_base;
    uint64_t exe_entry_rip;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t initial_stack_blob_id;
    uint32_t reason_sid;       // "exe-entry"
    uint32_t reserved;
    TCWT_CONTEXT_X64 context;
};

struct TCWT_PRE_SYSCALL_TRACE_STEP {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t rip_before;
    uint64_t rip_after;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
    uint64_t stack_before_blob_id;
    uint64_t stack_after_blob_id;
    uint32_t module_path_sid;
    uint32_t event_sid;        // "single-step"
    TCWT_CONTEXT_X64 context_before;
    TCWT_CONTEXT_X64 context_after;
};

struct TCWT_PRE_SYSCALL_TRACE_END {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t step_count;
    uint32_t pid;
    uint32_t tid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t first_syscall_site_id;
    uint64_t first_syscall_address;
    uint32_t first_syscall_number;
    uint32_t first_syscall_name_sid;
    uint32_t reason_sid;       // "first-syscall" or "step-limit"
    uint32_t reserved;
    uint64_t final_stack_blob_id;
    TCWT_CONTEXT_X64 context;
};

struct TCWT_PRE_SYSCALL_MEMORY_WRITE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t destination_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint32_t kind_sid;         // "stack-after-step"
    uint32_t source_sid;       // "pre-syscall-stack"
};
```

Stack snapshots are stored as ordinary `MEMORY_BLOB` records with reasons such as `pre-syscall-stack-entry`, `pre-syscall-stack-step`, and `pre-syscall-stack-final`. `TCWT_PRE_SYSCALL_MEMORY_WRITE` records currently describe observed stack-window changes by comparing before/after stack blob ids for each single-step transition.

### Between-syscall execution trace records

These records capture instruction/boundary transitions after completed syscalls, stopping each section at the next syscall-site breakpoint. This provides post-syscall execution evidence for every captured syscall boundary when tracing is not ended by timeout, process exit, or the per-boundary safety step limit.

The trace includes:

- RIP transitions for each single-step event.
- Full x64 GPR register snapshots before and after each step.
- Expanded stack snapshots before/after each step. The current writer captures a live frame window around the stack VAD containing `rsp` with a minimum of 16 KiB and a bounded maximum of 64 KiB, instead of only the requested top-of-stack byte count.
- Stack memory-write records when the stack window changes.
- Callback/return boundary metadata: source syscall, return RIP, next syscall site/address/name, and end reason.
- Import/thunk and loader/private runtime side-effect samples: before/after blobs for selected writable main-EXE image regions and writable/private ntdll regions captured at the boundary.
- Explicit decoded memory-dereference records for common x64 memory operands, including effective address, access kind, base/index/scale/displacement, before/after blobs, and instruction-byte blob reference.
- Pointer-followed memory blobs for live register values and stack-slot values observed during between-syscall stepping. These rows classify values as stack/module/heap/PEB/TEB/handle-like/scalar where the tracer can infer that safely.
- Boundary live-context records for start/end state, including PEB, TEB, ProcessParameters, ProcessHeap, Ldr, and the boundary stack blob.

```c
struct TCWT_BETWEEN_SYSCALL_TRACE_BEGIN {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;          // N means syscall N -> syscall N+1
    uint64_t from_call_id;
    uint64_t from_global_syscall_seq;
    uint32_t pid;
    uint32_t tid;
    uint32_t from_syscall_number;
    uint32_t from_syscall_name_sid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t start_stack_blob_id;
    uint64_t return_rip;              // RIP after the source syscall returns
    uint32_t reason_sid;              // "post-syscall-return"
    uint32_t reserved;
    TCWT_CONTEXT_X64 context;
};

struct TCWT_BETWEEN_SYSCALL_TRACE_STEP {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t rip_before;
    uint64_t rip_after;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
    uint64_t stack_before_blob_id;
    uint64_t stack_after_blob_id;
    uint32_t module_path_sid;
    uint32_t event_sid;               // "single-step"
    TCWT_CONTEXT_X64 context_before;
    TCWT_CONTEXT_X64 context_after;
};

struct TCWT_BETWEEN_SYSCALL_TRACE_END {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_count;
    uint64_t from_call_id;
    uint64_t to_call_id;              // 0 when next call id is not assigned yet
    uint64_t to_syscall_site_id;
    uint64_t to_syscall_address;
    uint32_t pid;
    uint32_t tid;
    uint32_t to_syscall_number;
    uint32_t to_syscall_name_sid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t final_stack_blob_id;
    uint32_t reason_sid;              // "next-syscall" or "step-limit"
    uint32_t reserved;
    TCWT_CONTEXT_X64 context;
};

struct TCWT_BETWEEN_SYSCALL_MEMORY_WRITE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_index;              // 0 or final step for sampled non-stack regions
    uint32_t pid;
    uint32_t tid;
    uint64_t destination_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint32_t kind_sid;                // stack-after-step, exe-import-thunk-or-writable-image, ntdll-private-writable
    uint32_t source_sid;              // between-syscall-stack, exe-image-writable, ntdll-private
};

struct TCWT_BETWEEN_SYSCALL_MEMORY_ACCESS {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t rip;                    // instruction RIP that performed the access
    uint64_t effective_address;
    uint64_t size;
    uint64_t before_blob_id;         // bytes at effective_address before the step
    uint64_t after_blob_id;          // bytes at effective_address after the step
    uint32_t access_kind_sid;        // read, write, read-write, call-target, unknown
    uint32_t classification_sid;     // stack-pointer, module-pointer, heap-pointer, peb-pointer, teb-pointer, handle-like-scalar, plain-scalar, etc.
    int32_t base_reg;                // x64 register number, -1 when absent
    int32_t index_reg;               // x64 register number, -1 when absent
    int32_t scale;
    int64_t displacement;
    uint64_t instruction_blob_id;    // instruction bytes used for decode
    uint64_t reserved;
};

struct TCWT_BETWEEN_SYSCALL_POINTER_BLOB {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t pointer_value;
    uint64_t region_base;
    uint64_t region_size;
    uint64_t blob_id;                // captured pointee bytes
    uint32_t source_sid;             // reg:rax, reg:rcx, stack-slot:0, etc.
    uint32_t classification_sid;     // pointer classification
    uint32_t access_kind_sid;        // live-pointer, live-stack-pointer, dereferenced-pointer, etc.
    uint32_t reserved;
};

struct TCWT_BETWEEN_SYSCALL_LIVE_CONTEXT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t stage_sid;              // between-start or between-end
    uint32_t reserved;
    uint64_t peb_address;
    uint64_t teb_address;
    uint64_t process_parameters;
    uint64_t process_heap;
    uint64_t ldr;
    uint64_t stack_blob_id;
    uint64_t peb_blob_id;
    uint64_t teb_blob_id;
    uint64_t process_parameters_blob_id;
    uint64_t process_heap_blob_id;
    uint64_t ldr_blob_id;
};
```

Non-stack side-effect samples are represented as `TCWT_BETWEEN_SYSCALL_MEMORY_WRITE` rows pointing to before/after `MEMORY_BLOB` ids. These rows are emitted only when the sampled region's after blob differs from its before blob. The sampled regions are intentionally bounded in v1 to keep traces practical.

`TCWT_BETWEEN_SYSCALL_MEMORY_ACCESS` is the preferred record for exact between-syscall memory reads and writes. The v1 decoder handles common x64 ModRM/SIB memory-operand forms and records all first reads of a page-range/access-size tuple, plus all writes/read-writes whose captured bytes changed. Unsupported instructions still retain their `TCWT_BETWEEN_SYSCALL_TRACE_STEP` register/module rows and instruction-byte blobs may still be present through nearby access records.

`TCWT_BETWEEN_SYSCALL_POINTER_BLOB` captures bounded pointee data for live registers and stack slots. It is meant to cover helper-call arguments, heap/internal runtime objects, module pointers, PEB/TEB pointers, and callback or thunk targets when those values are visible in registers or stack slots during the path.

`TCWT_BETWEEN_SYSCALL_LIVE_CONTEXT` captures boundary-final and boundary-start private process state. The PEB/TEB captures are fixed 4 KiB windows in v1, with additional 4 KiB pointee blobs for `ProcessParameters`, `ProcessHeap`, and `Ldr` when non-null and readable.

---

## Decision diagnostics records

Decision diagnostics records are intended to explain why execution selected one helper path before a syscall boundary. They use stable IDs already present in TCWT:

- `module_id` comes from `MODULE_LOAD` / `MODULE_SNAPSHOT`.
- `string_id` is the TCWT string table id.
- `call_stack_id` is assigned by the tracer for each emitted syscall-entry or syscall-exit stack.

The broader record-family range `0x0460..0x0472` is reserved for post-barrier diagnostics. In the current implementation, A1-A4 emit concrete rows for call stacks, conditional branch windows, and RIP windows. Later heap/object/helper records use the reserved IDs but are not emitted until those phases are implemented.

```c
struct TCWT_DECISION_CALL_STACK {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_stack_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t phase_sid;              // entry or exit
    uint32_t frame_index;
    uint64_t rip;
    uint64_t rsp;
    uint64_t rbp;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
    uint32_t unwind_status_sid;      // context, stack-scan, stack-read-failed
    uint32_t reserved;
};

struct TCWT_DECISION_BRANCH {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_stack_id;
    uint64_t boundary_index;
    uint64_t step_index;
    int32_t order_from_syscall;      // negative; -1 is closest to the syscall
    uint32_t pid;
    uint32_t tid;
    uint64_t rip;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
    uint64_t fallthrough_target;
    uint64_t taken_target;
    uint32_t was_taken;
    uint32_t operand_blob_id;        // 0 when no cheap operand blob was captured
};

struct TCWT_DECISION_RIP_WINDOW {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_stack_id;
    uint64_t boundary_index;
    uint64_t step_index;
    int32_t order_index;             // negative for pre-entry; positive for post-exit
    uint32_t pid;
    uint32_t tid;
    uint32_t phase_sid;              // pre-entry or post-exit
    uint64_t rip;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
};
```

Call stacks are emitted at every observed syscall breakpoint (`phase=entry`) and after accepted syscalls return (`phase=exit`). The v1 stack capture is a conservative user-mode stack scan from the captured x64 context: frame 0 is the context RIP/RSP/RBP and later frames are return-address candidates read from the user stack. `unwind_status_sid` identifies whether a frame came from the context, a stack scan, or a failed stack read.

Branch rows are emitted from the between-syscall single-step stream. The tracer decodes common x64 conditional branches (`Jcc rel8` and `0F 8x rel32`) and keeps the final 32 decoded conditional branches before the next syscall boundary. `was_taken` is computed by comparing the post-step RIP with the decoded taken target.

RIP-window rows capture the previous 16 retired RIPs before syscall entry (`phase=pre-entry`) and the first 16 retired RIPs after syscall exit (`phase=post-exit`) when between-syscall tracing is active.

### Heap, object, handle, and loader diagnostics

A5-A9 add structured rows for process heap fields, heap writes, handle-backed object observations, logical handle state, and loader/private writes. These rows are emitted in addition to raw memory blobs.

```c
struct TCWT_HEAP_SNAPSHOT_FIELD {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t phase_sid;              // between-start or between-end
    uint32_t value_kind_sid;         // u64 in v1
    uint64_t heap_base;
    uint64_t heap_region_size;
    uint64_t field_offset;
    uint64_t value;
    uint64_t target_structure_id;
    uint32_t classification_sid;
    uint32_t reserved;
};

struct TCWT_HEAP_FIELD_EVENT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t heap_base;
    uint64_t field_offset;
    uint64_t old_value;
    uint64_t new_value;
    uint64_t writer_rip;
    uint64_t writer_module_id;
    uint64_t writer_module_offset;
    uint64_t call_stack_id;
};

struct TCWT_HEAP_WRITE_EVENT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t destination_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint64_t writer_rip;
    uint64_t writer_module_id;
    uint64_t writer_module_offset;
    uint32_t write_source_kind_sid;  // guest-instruction in v1
    uint32_t reserved;
    uint64_t target_structure_id;
};

struct TCWT_OBJECT_INSTANCE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t object_id;
    uint64_t first_boundary_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t object_kind_sid;
    uint32_t source_sid;
    uint64_t guest_address;
    uint64_t creator_rip;
    uint64_t creator_module_id;
    uint64_t creator_module_offset;
    uint64_t creator_call_stack_id;
    uint64_t related_handle;
    uint64_t parent_object_id;
    uint64_t backing_heap_base;
    uint64_t initial_blob_id;
};

struct TCWT_OBJECT_FIELD_EVENT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t object_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t field_offset;
    uint64_t old_value;
    uint64_t new_value;
    uint64_t writer_rip;
    uint64_t writer_module_id;
    uint64_t writer_module_offset;
    uint64_t call_stack_id;
};

struct TCWT_HANDLE_STATE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t handle_value;
    uint64_t object_id;
    uint32_t object_kind_sid;
    uint32_t granted_access;
    uint32_t handle_attributes;
    uint32_t reserved;
    uint64_t creator_syscall_index;
    uint64_t creator_rip;
};

struct TCWT_HANDLE_EVENT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t handle_value;
    uint32_t event_kind_sid;         // create, open, close
    uint32_t reserved;
    uint64_t object_id;
    uint64_t rip;
};

struct TCWT_LOADER_STATE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t module_id;
    uint64_t base;
    uint64_t size;
    uint64_t load_count;
    uint32_t flags32;
    uint32_t reserved;
    uint64_t ldr_entry_blob_id;
};

struct TCWT_LOADER_WRITE_EVENT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t target_kind_sid;        // PEB, TEB, ntdll-global, module-image
    uint32_t reserved;
    uint64_t target_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint64_t writer_rip;
    uint64_t writer_module_id;
    uint64_t writer_module_offset;
    uint64_t call_stack_id;
};
```

Heap snapshots currently emit qword fields for `ProcessHeap + 0x0..0x800` at between-syscall boundary start/end. This covers the requested fixed offsets and also the full low heap header window. Heap field events are emitted when a decoded guest write changes a tracked qword field in that window.

Heap write and loader write events are driven by the between-syscall decoded memory-access stream. They include exact destination, size, before/after blob ids, writer RIP, writer module id, and module-relative offset.

Object instances are emitted for handle-backed objects observed through successful create/open syscalls and `NtQueryObject` duplication. Handle state rows are emitted at between-syscall boundaries when `--capture-handles` is enabled. Loader state rows mirror the live module set at boundaries; loader write events tag writes into PEB, TEB, ntdll image/global state, or other loaded module images.

### Helper, pointer semantic, and barrier-focus diagnostics

A10-A13 add structured helper-chain rows, helper allocation context, pointer semantic rows, and generic focus-link rows. The current focus preset is `easygui_67_68`, but the raw record is generic and can represent future barrier ranges.

```c
struct TCWT_HELPER_CHAIN {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t syscall_index;
    uint64_t helper_chain_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t depth;
    uint32_t reserved;
    uint64_t rip;
    uint64_t module_id;
    uint64_t module_offset;
};

struct TCWT_HELPER_ALLOC_CONTEXT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t helper_chain_id;
    uint32_t pid;
    uint32_t tid;
    uint64_t helper_rip;
    uint64_t helper_module_id;
    uint64_t helper_module_offset;
    uint32_t arg_index;
    uint32_t arg_name_sid;
    uint64_t raw_value;
    uint64_t pointee_blob_id;
    uint64_t related_object_id;
    uint64_t related_heap_base;
};

struct TCWT_POINTER_SEMANTIC {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t source_kind_sid;        // register, stack slot, syscall arg, object field, heap field
    uint32_t classification_sid;     // heap-private, object, loader, stack, module-private, unknown
    uint64_t source_address;
    uint64_t source_rip;
    uint64_t pointer_value;
    uint64_t region_base;
    uint64_t region_size;
    uint64_t object_id;
    uint64_t structure_id;
    uint64_t blob_id;
};

struct TCWT_BARRIER_FOCUS_LINK {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t focus_sid;              // easygui_67_68 in v1
    uint32_t category_sid;           // helper_chains, object_reads, heap_transitions, focused_blobs
    uint32_t label_sid;
    uint32_t reserved;
    uint64_t rip;
    uint64_t address;
    uint64_t blob_id;
    uint64_t related_object_id;
    uint64_t related_heap_base;
    uint64_t helper_chain_id;
    uint64_t field_offset;
    uint64_t value;
};
```

Helper chains are emitted at syscall entry by scanning up to eight caller return-address candidates from the entry context stack. Helper allocation context rows are emitted from decoded syscall arguments after entry argument capture, including available pointee blob ids and related heap/object ids.

Pointer semantic rows are emitted for followed live register and stack-slot pointers during between-syscall stepping. They supplement raw pointer blobs with source kind, source RIP, region information, classification, object/structure ids when known, and blob id.

Barrier focus links are cross-reference records. For `easygui_67_68`, the tracer tags helper-chain frames, pointer/object reads, heap field transitions, and focused blobs for `rbx`, `rbx+0x90`, `rbx+0x170`, `rdi`, and heap-node offsets `+0x1d30`, `+0x1d90`, `+0x1e50`, `+0x1ed0`, `+0x1f10`, and `+0x2060` when the relevant boundary and address are observed.

### Recognized structures, write provenance, and hotspots

The final post-barrier diagnostics add normalized structure identity, unified write provenance, and compact hotspot summaries.

```c
struct TCWT_RECOGNIZED_STRUCTURE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t structure_id;
    uint64_t first_boundary_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t structure_kind_sid;
    uint32_t reserved;
    uint64_t base_address;
    uint64_t owner_object_id;
    uint64_t owner_heap_base;
};

struct TCWT_WRITE_PROVENANCE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t destination_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint64_t writer_rip;
    uint64_t writer_module_id;
    uint64_t writer_module_offset;
    uint32_t write_source_kind_sid;
    uint32_t reserved;
    uint64_t helper_chain_id;
};

struct TCWT_DECISION_HOTSPOT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t hotspot_kind_sid;
    uint32_t summary_string_sid;
    uint64_t primary_rip;
    uint64_t module_id;
    uint64_t module_offset;
    uint64_t related_heap_base;
    uint64_t related_object_id;
};
```

Recognized structures are emitted for PEB, TEB, PEB loader data, process parameters, process heap, and handle-backed objects when observed. Write provenance rows unify heap and loader/private write events under one table with writer RIP/module/offset and helper-chain id. Decision hotspots summarize conditional branches, helper chains, heap transitions, object instances, and loader/private writes.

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
    uint8_t  reserved_zero[32];  // formerly checksum; zero in secure-context raw traces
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

    uint8_t  reserved_zero[32];  // formerly checksum; zero in secure-context raw traces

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
    Compatibility option. Module values are preserved raw in this secure-context format.

--minidump <policy>
    none
    start
    exit
    exception
    start,exit
    Optional. Embed minidump as TCWT_REC_MINIDUMP_BLOB.

--privacy <policy>
    Compatibility option. The tracer now records raw values in this secure-context format.

--no-buffer-contents
    Compatibility option. The tracer now records raw MEMORY_BLOB bytes because runtime replay requires them.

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

Inspect summary options:

--objects
--paths
--handles
--gaps
--blobs
--replay-readiness
```

Optional minidumps can be useful for state reconstruction; Microsoft’s `MiniDumpWriteDump` writes process dump information without saving the whole process address space by default, and its dump type controls what information is included. ([Microsoft Learn][5])
