#pragma once
#include <cstdint>

constexpr uint32_t TCWT_MAGIC = 0x54574354u;
constexpr uint32_t TREC_MAGIC = 0x43455254u;

enum : uint16_t { TCWT_ARCH_X64 = 1 };
enum : uint16_t { TCWT_ENDIAN_LITTLE = 1 };

enum TCWT_RECORD_TYPE : uint16_t {
    TCWT_REC_TRACE_BEGIN = 0x0001, TCWT_REC_TRACE_END = 0x0002, TCWT_REC_STRING_TABLE = 0x0003,
    TCWT_REC_PROCESS_START = 0x0100, TCWT_REC_PROCESS_END = 0x0101,
    TCWT_REC_THREAD_START = 0x0110, TCWT_REC_THREAD_END = 0x0111,
    TCWT_REC_MODULE_LOAD = 0x0120, TCWT_REC_MODULE_UNLOAD = 0x0121,
    TCWT_REC_MEMORY_BLOB = 0x0201,
    TCWT_REC_MINIDUMP_BLOB = 0x0202,
    TCWT_REC_DECODED_VALUE = 0x0203,
    TCWT_REC_SYSCALL_SITE = 0x0300, TCWT_REC_SYSCALL_PROTOTYPE = 0x0301,
    TCWT_REC_ARG_DB_SOURCE = 0x0302,
    TCWT_REC_BREAKPOINT_STATE = 0x0303,
    TCWT_REC_SYSCALL_COMPLETE = 0x0310, TCWT_REC_SYSCALL_UNFINISHED = 0x0311,
    TCWT_REC_HANDLE_OBSERVED = 0x0400, TCWT_REC_HANDLE_CLOSED = 0x0401,
    TCWT_REC_OBJECT_OBSERVED = 0x0410,
    TCWT_REC_PATH_OBSERVED = 0x0411,
    TCWT_REC_SEMANTIC_GAP = 0x0412,
    TCWT_REC_OBJECT_RELATION = 0x0413,
    TCWT_REC_PATH_TRANSLATION = 0x0414,
    TCWT_REC_ACCESS_DECISION = 0x0415,
    TCWT_REC_REPLAY_SYSCALL_RESULT = 0x0420,
    TCWT_REC_REPLAY_HANDLE_MAP = 0x0421,
    TCWT_REC_REPLAY_MEMORY_EFFECT = 0x0422,
    TCWT_REC_REPLAY_FILE_EFFECT = 0x0423,
    TCWT_REC_REPLAY_REGISTRY_EFFECT = 0x0424,
    TCWT_REC_REPLAY_WAIT_EFFECT = 0x0425,
    TCWT_REC_MODEL_REQUIRED = 0x0430,
    TCWT_REC_REPLAY_READINESS = 0x0431,
    TCWT_REC_MODULE_SNAPSHOT = 0x0440,
    TCWT_REC_SYSCALL_MODULE_CONTEXT = 0x0441,
    TCWT_REC_MEMORY_WRITE = 0x0442,
    TCWT_REC_HANDLE_TABLE_SNAPSHOT = 0x0443,
    TCWT_REC_THREAD_TIMELINE = 0x0444,
    TCWT_REC_PROCESS_STATE_SNAPSHOT = 0x0445,
    TCWT_REC_TRANSITION_EVENT = 0x0446,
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
    TCWT_REC_EXCEPTION = 0x0500, TCWT_REC_WARNING = 0x0600, TCWT_REC_ERROR = 0x0601
};

enum : uint64_t {
    TCWT_FLAG_FINALIZED = 1ull << 0, TCWT_FLAG_HAS_MINIDUMP_BLOBS = 1ull << 1, TCWT_FLAG_HAS_FULL_CONTEXTS = 1ull << 2,
    TCWT_FLAG_HAS_POINTER_SNAPSHOTS = 1ull << 3, TCWT_FLAG_HAS_HANDLE_MODEL = 1ull << 4,
    TCWT_FLAG_CAPTURED_WIN32U = 1ull << 5, TCWT_FLAG_CAPTURED_DIRECT_SYSCALLS = 1ull << 6,
    TCWT_FLAG_HAS_PRE_SYSCALL_TRACE = 1ull << 7
};

enum : uint16_t { TCWT_NS_UNKNOWN = 0xffff, TCWT_NS_NTDLL_NATIVE = 1, TCWT_NS_WIN32U_GUI = 2, TCWT_NS_DIRECT = 3 };
enum : uint16_t { TCWT_ARG_IN = 1, TCWT_ARG_OUT = 2, TCWT_ARG_INOUT = 3 };
enum : uint16_t { TCWT_LOC_R10 = 1, TCWT_LOC_RDX = 2, TCWT_LOC_R8 = 3, TCWT_LOC_R9 = 4, TCWT_LOC_STACK = 5, TCWT_LOC_UNKNOWN = 0xffff };
enum : uint16_t { TCWT_VAL_UNKNOWN = 0, TCWT_VAL_U64 = 1, TCWT_VAL_POINTER = 3, TCWT_VAL_HANDLE = 4, TCWT_VAL_NTSTATUS = 5, TCWT_VAL_UTF16_STRING = 8, TCWT_VAL_OBJECT_ATTRS = 9, TCWT_VAL_BUFFER = 10, TCWT_VAL_STRUCT = 11 };
enum : uint16_t { TCWT_DEC_SCALAR = 1, TCWT_DEC_POINTER_RAW = 2, TCWT_DEC_BUFFER_BY_SIZE_ARG = 3, TCWT_DEC_UNICODE_STRING = 4, TCWT_DEC_OBJECT_ATTRIBUTES = 5, TCWT_DEC_IO_STATUS_BLOCK = 6, TCWT_DEC_CLIENT_ID = 7, TCWT_DEC_HANDLE = 8, TCWT_DEC_STRUCT_BYTES = 9, TCWT_DEC_POINTER_TO_POINTER = 10 };

#pragma pack(push, 1)
struct TCWT_FILE_HEADER {
    uint32_t magic;
    uint16_t major_version;
    uint16_t minor_version;
    uint16_t header_size;
    uint16_t pointer_size;
    uint16_t endian;
    uint16_t arch;
    uint64_t flags;
    uint64_t created_filetime_utc;
    uint64_t qpc_frequency;
    uint64_t record_stream_offset;
    uint64_t footer_offset;
    uint8_t trace_uuid[16];
    uint8_t reserved[64];
};

struct TCWT_RECORD_HEADER {
    uint32_t magic;
    uint16_t type;
    uint16_t flags;
    uint32_t header_size;
    uint32_t payload_size;
    uint64_t sequence_id;
    uint64_t qpc_timestamp;
    uint32_t payload_crc32c;
    uint32_t header_crc32c;
};

struct TCWT_BLOB_REF {
    uint64_t blob_id;
    uint64_t offset;
    uint64_t size;
    uint32_t encoding;
    uint32_t flags;
    uint8_t reserved_zero[32];
};

struct TCWT_CONTEXT_X64 {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15, rip, eflags;
};

struct TCWT_SYSCALL_SITE {
    uint64_t site_id;
    uint64_t address;
    uint64_t module_id;
    uint64_t module_offset;
    uint32_t syscall_number;
    uint32_t name_sid;
    uint16_t syscall_namespace;
    uint16_t site_kind;
    uint16_t confidence;
    uint16_t bytes_len;
    uint8_t original_bytes[16];
};

struct TCWT_ARG_PROTOTYPE {
    uint32_t name_sid, type_sid, semantic_sid;
    uint16_t index, direction, location_hint, decode_policy;
    int32_t size_from_arg, count_from_arg;
};

struct TCWT_SYSCALL_PROTOTYPE {
    uint32_t prototype_id, name_sid, return_type_sid, arg_count;
};

struct TCWT_ARG_DB_SOURCE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint32_t path_sid;
    uint32_t format_sid;
    uint64_t file_size;
    uint8_t reserved_zero[32];
};

struct TCWT_BREAKPOINT_STATE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t site_id;
    uint64_t address;
    uint32_t action_sid; // install, restore, reinstall
    uint32_t status;
};

struct TCWT_MEMORY_BLOB {
    uint64_t blob_id, source_address, captured_size, requested_size;
    uint32_t memory_protect, memory_state, memory_type, read_status, compression;
    uint8_t reserved_zero[32];
};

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

struct TCWT_ARG_CAPTURE {
    uint16_t index, direction, location, value_kind;
    uint32_t name_sid, type_sid;
    uint64_t raw_value_before, raw_value_after;
    uint32_t decode_status_before, decode_status_after;
    TCWT_BLOB_REF decoded_before, decoded_after, pointee_before, pointee_after;
};

struct TCWT_SYSCALL_COMPLETE {
    uint64_t call_id;
    uint32_t pid, tid;
    uint64_t thread_seq, global_syscall_seq, per_thread_syscall_seq, site_id;
    uint16_t arch, syscall_namespace, status_kind, flags;
    uint32_t syscall_number, syscall_name_sid, prototype_id, arg_count;
    uint64_t qpc_enter, qpc_exit, filetime_enter_utc, filetime_exit_utc;
    uint64_t rip_enter, rsp_enter, return_address;
    uint64_t raw_rax_return, interpreted_status;
    TCWT_CONTEXT_X64 before, after;
    TCWT_BLOB_REF stack_before, stack_after;
};

struct TCWT_HANDLE_OBSERVED {
    uint64_t object_id, call_id;
    uint32_t pid, tid;
    uint64_t handle_value;
    uint32_t object_type_sid, nt_name_sid, dos_name_sid, semantic_sid;
    uint32_t granted_access, attributes, create_options, share_access;
};

struct TCWT_HANDLE_CLOSED {
    uint64_t object_id, call_id, handle_value;
    uint32_t pid, tid;
};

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
    uint32_t effect_sid;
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
    uint32_t effect_sid;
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
    uint32_t effect_sid;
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
    uint32_t effect_sid;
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
    uint32_t subsystem_sid;
    uint32_t required_model_sid;
    uint32_t reason_sid;
    uint32_t readiness_sid;
};

struct TCWT_REPLAY_READINESS {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint32_t subsystem_sid;
    uint32_t readiness_sid;
    uint32_t supported_count;
    uint32_t gap_count;
    uint32_t syscall_count;
    uint32_t reserved;
};

struct TCWT_MODULE_SNAPSHOT {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_id;
    uint32_t pid;
    uint32_t tid;
    uint32_t module_count;
    uint32_t reason_sid;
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
    uint32_t reason_sid;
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
    uint32_t event_sid;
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
    uint32_t reason_sid;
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
    uint32_t kind_sid;
    uint32_t source_sid;
};

struct TCWT_BETWEEN_SYSCALL_TRACE_BEGIN {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t from_call_id;
    uint64_t from_global_syscall_seq;
    uint32_t pid;
    uint32_t tid;
    uint32_t from_syscall_number;
    uint32_t from_syscall_name_sid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t start_stack_blob_id;
    uint64_t return_rip;
    uint32_t reason_sid;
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
    uint32_t event_sid;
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
    uint64_t to_call_id;
    uint64_t to_syscall_site_id;
    uint64_t to_syscall_address;
    uint32_t pid;
    uint32_t tid;
    uint32_t to_syscall_number;
    uint32_t to_syscall_name_sid;
    uint64_t qpc_timestamp;
    uint64_t filetime_utc;
    uint64_t final_stack_blob_id;
    uint32_t reason_sid;
    uint32_t reserved;
    TCWT_CONTEXT_X64 context;
};

struct TCWT_BETWEEN_SYSCALL_MEMORY_WRITE {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t trace_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint64_t destination_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint32_t kind_sid;
    uint32_t source_sid;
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
    uint64_t rip;
    uint64_t effective_address;
    uint64_t size;
    uint64_t before_blob_id;
    uint64_t after_blob_id;
    uint32_t access_kind_sid;
    uint32_t classification_sid;
    int32_t base_reg;
    int32_t index_reg;
    int32_t scale;
    int64_t displacement;
    uint64_t instruction_blob_id;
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
    uint64_t blob_id;
    uint32_t source_sid;
    uint32_t classification_sid;
    uint32_t access_kind_sid;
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
    uint32_t stage_sid;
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

struct TCWT_DECISION_CALL_STACK {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_stack_id;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t phase_sid;
    uint32_t frame_index;
    uint64_t rip;
    uint64_t rsp;
    uint64_t rbp;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
    uint32_t unwind_status_sid;
    uint32_t reserved;
};

struct TCWT_DECISION_BRANCH {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_stack_id;
    uint64_t boundary_index;
    uint64_t step_index;
    int32_t order_from_syscall;
    uint32_t pid;
    uint32_t tid;
    uint64_t rip;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
    uint64_t fallthrough_target;
    uint64_t taken_target;
    uint32_t was_taken;
    uint32_t operand_blob_id;
};

struct TCWT_DECISION_RIP_WINDOW {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t call_stack_id;
    uint64_t boundary_index;
    uint64_t step_index;
    int32_t order_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t phase_sid;
    uint64_t rip;
    uint64_t module_id;
    uint64_t module_base;
    uint64_t module_offset;
};

struct TCWT_HEAP_SNAPSHOT_FIELD {
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint64_t boundary_index;
    uint64_t step_index;
    uint32_t pid;
    uint32_t tid;
    uint32_t phase_sid;
    uint32_t value_kind_sid;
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
    uint32_t write_source_kind_sid;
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
    uint32_t event_kind_sid;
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
    uint32_t target_kind_sid;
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
    uint32_t source_kind_sid;
    uint32_t classification_sid;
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
    uint32_t focus_sid;
    uint32_t category_sid;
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
#pragma pack(pop)
