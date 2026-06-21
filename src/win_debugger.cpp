#include "win_debugger.h"
#include "breakpoints.h"
#include "decoder.h"
#include "memory_reader.h"
#include "prototypes.h"
#include "syscall_filter.h"
#include "syscall_sites.h"
#include "tcwt_writer.h"
#include "util.h"
#include <windows.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <unordered_map>
#include <unordered_set>

enum OBJECT_INFORMATION_CLASS_LOCAL {
    ObjectBasicInformationLocal = 0,
    ObjectNameInformationLocal = 1,
    ObjectTypeInformationLocal = 2
};

using NtQueryObjectFn = LONG (NTAPI*)(HANDLE, OBJECT_INFORMATION_CLASS_LOCAL, PVOID, ULONG, PULONG);
using NtQueryInformationProcessFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQueryInformationThreadFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

#pragma pack(push, 8)
struct RemoteUnicodeString {
    uint16_t Length;
    uint16_t MaximumLength;
    uint64_t Buffer;
};

struct RemoteObjectAttributes {
    uint32_t Length;
    uint32_t Padding0;
    uint64_t RootDirectory;
    uint64_t ObjectName;
    uint32_t Attributes;
    uint32_t Padding1;
    uint64_t SecurityDescriptor;
    uint64_t SecurityQualityOfService;
};

struct ProcessBasicInfoLocal {
    LONG ExitStatus;
    uint64_t PebBaseAddress;
    uint64_t AffinityMask;
    LONG BasePriority;
    uint64_t UniqueProcessId;
    uint64_t InheritedFromUniqueProcessId;
};

struct ClientIdLocal {
    uint64_t UniqueProcess;
    uint64_t UniqueThread;
};

struct ThreadBasicInfoLocal {
    LONG ExitStatus;
    uint64_t TebBaseAddress;
    ClientIdLocal ClientId;
    uint64_t AffinityMask;
    LONG Priority;
    LONG BasePriority;
};
#pragma pack(pop)

struct ThreadState {
    HANDLE handle = nullptr;
    uint64_t seq = 0;
    uint64_t perThreadSyscalls = 0;
    bool pending = false;
    bool record = false;
    uint64_t pendingCallId = 0;
    uint64_t entryCallStackId = 0;
    uint64_t exitCallStackId = 0;
    uint64_t helperChainId = 0;
    uint64_t pendingSiteAddress = 0;
    uint64_t pendingSiteId = 0;
    uint32_t syscallNumber = 0;
    std::string syscallName;
    uint16_t ns = TCWT_NS_UNKNOWN;
    EntryCapture entry;
    std::vector<HANDLE> suspendedSiblings;
};

struct LiveModule {
    ModuleInfo info;
    uint64_t loadSeq = 0;
    uint64_t unloadSeq = 0;
    bool loaded = true;
};

struct BetweenMemorySample {
    uint64_t address = 0;
    uint64_t size = 0;
    TCWT_BLOB_REF before{};
    std::string kind;
    std::string source;
};

struct DecisionBranchSample {
    uint64_t step_index = 0;
    uint64_t rip = 0;
    uint64_t fallthrough = 0;
    uint64_t taken_target = 0;
    bool was_taken = false;
    uint32_t operand_blob_id = 0;
};

struct HeapFieldValue {
    uint64_t value = 0;
    bool valid = false;
};

struct HandleStateInfo {
    uint64_t object_id = 0;
    std::string object_kind;
    uint32_t granted_access = 0;
    uint32_t attributes = 0;
    uint64_t creator_syscall_index = 0;
    uint64_t creator_rip = 0;
};

struct DecodedMemoryOperand {
    bool valid = false;
    uint64_t effective = 0;
    uint64_t size = 0;
    int baseReg = -1;
    int indexReg = -1;
    int scale = 1;
    int64_t displacement = 0;
    std::string access;
};

struct TraceState {
    TraceOptions opt;
    TcwtWriter writer;
    PrototypeDb protos;
    SyscallFilter filter;
    BreakpointManager bps;
    HANDLE process = nullptr;
    DWORD pid = 0;
    DWORD mainTid = 0;
    uint64_t nextThreadSeq = 0;
    uint64_t nextModuleId = 0;
    uint64_t nextCallId = 0;
    uint64_t globalSyscalls = 0;
    uint64_t objectId = 0;
    uint64_t pathId = 0;
    uint64_t relationId = 0;
    uint64_t capturedEvents = 0;
    uint64_t nextTimelineEvent = 0;
    uint64_t nextCallStackId = 0;
    uint64_t nextHelperChainId = 0;
    uint64_t nextStructureId = 0;
    uint64_t moduleEventSeq = 0;
    uint64_t preTraceId = 1;
    uint64_t preTraceStep = 0;
    uint64_t exeBase = 0;
    uint64_t exeEntryRip = 0;
    uint64_t preTraceEntrySiteId = 0xfffffffffff00001ull;
    uint64_t preTraceStepLimit = 1000000;
    uint64_t betweenTraceId = 1;
    uint64_t betweenTraceStep = 0;
    uint64_t betweenTraceBoundary = 0;
    uint64_t betweenTraceFromCallId = 0;
    uint64_t betweenTraceFromGlobalSeq = 0;
    uint64_t betweenTraceCallStackId = 0;
    uint64_t betweenTraceHeapBase = 0;
    uint64_t betweenTraceHeapRegionSize = 0;
    uint64_t betweenTraceStepLimit = 50000;
    uint32_t betweenTraceFromSyscallNumber = 0;
    std::string betweenTraceFromSyscallName;
    bool directScanDone = false;
    bool startMinidumpWritten = false;
    bool preTraceArmed = false;
    bool preTraceActive = false;
    bool preTraceDone = false;
    bool betweenTraceActive = false;
    bool betweenTracePendingStart = false;
    DWORD preTraceTid = 0;
    DWORD betweenTraceTid = 0;
    TCWT_CONTEXT_X64 preTracePrevContext{};
    TCWT_BLOB_REF preTracePrevStack{};
    TCWT_CONTEXT_X64 betweenTracePrevContext{};
    TCWT_BLOB_REF betweenTracePrevStack{};
    bool betweenPendingAccessValid = false;
    uint64_t betweenPendingRip = 0;
    DecodedMemoryOperand betweenPendingAccess{};
    TCWT_BLOB_REF betweenPendingAccessBefore{};
    TCWT_BLOB_REF betweenPendingInstruction{};
    std::vector<uint8_t> betweenPendingAccessBeforeBytes;
    std::vector<BetweenMemorySample> betweenTraceSamples;
    std::unordered_set<std::string> betweenSeenPointerRanges;
    std::unordered_set<std::string> betweenSeenReadRanges;
    std::deque<uint64_t> decisionRipHistory;
    std::deque<DecisionBranchSample> decisionBranches;
    std::unordered_map<uint64_t, HeapFieldValue> heapFieldValues;
    std::unordered_map<DWORD, ThreadState> threads;
    std::unordered_map<uint64_t, SyscallSiteInfo> sitesByAddress;
    std::unordered_map<uint64_t, uint64_t> modulesByBase;
    std::unordered_map<uint64_t, LiveModule> liveModules;
    std::unordered_map<uint64_t, uint64_t> handleObjects;
    std::unordered_map<uint64_t, std::string> handleTypes;
    std::unordered_map<uint64_t, HandleStateInfo> handleState;
    std::unordered_map<uint64_t, uint64_t> structureIdsByAddress;
    struct ReadinessCounts {
        uint32_t supported = 0;
        uint32_t gaps = 0;
        uint32_t total = 0;
    };
    std::unordered_map<std::string, ReadinessCounts> readiness;
};

static bool write_minidump_record(TraceState& s, const std::string& reason, DWORD tid, const EXCEPTION_RECORD* exceptionRecord = nullptr);
static void register_site(TraceState& s, SyscallSiteInfo& site);

static bool has_token(const std::wstring& list, const std::wstring& token) {
    std::wstring x = lower_w(list);
    return x == L"all" || x.find(token) != std::wstring::npos;
}

static bool minidump_wanted(const TraceState& s, const std::wstring& reason) {
    std::wstring p = lower_w(s.opt.minidump);
    return p == L"all" || p == reason || p.find(reason) != std::wstring::npos;
}

static std::string raw_string(const TraceState& s, const std::wstring& value) {
    (void)s;
    return narrow(value);
}

static uint64_t effective_stack_bytes(const TraceState& s) {
    std::wstring snap = lower_w(s.opt.snapshot);
    if (snap == L"none" || snap == L"pointer-args") return 0;
    return s.opt.stackBytes;
}

static uint64_t effective_blob_bytes(const TraceState& s) {
    std::wstring snap = lower_w(s.opt.snapshot);
    if (snap == L"none") return 0;
    return s.opt.maxBlobBytes;
}

static bool readable_protect(DWORD protect) {
    if (protect & PAGE_GUARD) return false;
    protect &= 0xff;
    return protect == PAGE_READONLY || protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
           protect == PAGE_EXECUTE_READ || protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
}

static std::string semantic_from_type_or_syscall(const std::string& objectType, const std::string& syscallName) {
    if (objectType == "File") return "file";
    if (objectType == "Directory") return "directory";
    if (objectType == "Key") return "registry_key";
    if (objectType == "Section") return "section";
    if (objectType == "Thread") return "thread";
    if (objectType == "Process") return "process";
    if (objectType == "Event") return "event";
    if (objectType == "Mutant") return "mutant";
    if (objectType == "Semaphore") return "semaphore";
    if (objectType == "Timer") return "timer";
    if (objectType == "PseudoHandle") return "pseudo_handle";
    if (syscallName.find("File") != std::string::npos) return "file";
    if (syscallName.find("Key") != std::string::npos) return "registry_key";
    if (syscallName.find("Section") != std::string::npos) return "section";
    if (syscallName.find("Thread") != std::string::npos) return "thread";
    if (syscallName.find("Event") != std::string::npos) return "event";
    if (syscallName == "NtClose") return "handle_lifecycle";
    if (syscallName.find("VirtualMemory") != std::string::npos) return "virtual_memory";
    if (syscallName.find("PerformanceCounter") != std::string::npos || syscallName.find("SystemTime") != std::string::npos) return "time";
    if (syscallName.find("WaitFor") != std::string::npos || syscallName.find("DelayExecution") != std::string::npos) return "wait";
    if (syscallName.find("InformationProcess") != std::string::npos) return "process_info";
    if (syscallName.find("SystemInformation") != std::string::npos) return "system_info";
    return "unknown";
}

static std::string subsystem_from_syscall(const std::string& syscallName, uint16_t ns = TCWT_NS_UNKNOWN) {
    if (ns == TCWT_NS_WIN32U_GUI || syscallName.rfind("NtUser", 0) == 0 || syscallName.rfind("NtGdi", 0) == 0) return "gui_win32k";
    if (syscallName.find("File") != std::string::npos || syscallName.find("Directory") != std::string::npos) return "file";
    if (syscallName.find("Key") != std::string::npos || syscallName.find("Registry") != std::string::npos) return "registry";
    if (syscallName.find("VirtualMemory") != std::string::npos || syscallName.find("Section") != std::string::npos || syscallName.find("ViewOfSection") != std::string::npos) return "memory";
    if (syscallName.find("Process") != std::string::npos || syscallName.find("JobObject") != std::string::npos) return "process";
    if (syscallName.find("Thread") != std::string::npos) return "thread";
    if (syscallName.find("Wait") != std::string::npos || syscallName.find("DelayExecution") != std::string::npos ||
        syscallName.find("Event") != std::string::npos || syscallName.find("Semaphore") != std::string::npos ||
        syscallName.find("Mutant") != std::string::npos || syscallName.find("Timer") != std::string::npos ||
        syscallName.find("IoCompletion") != std::string::npos) return "sync";
    if (syscallName.find("SystemTime") != std::string::npos || syscallName.find("PerformanceCounter") != std::string::npos) return "time";
    if (syscallName.find("Alpc") != std::string::npos) return "alpc";
    if (syscallName.find("Token") != std::string::npos || syscallName.find("Security") != std::string::npos) return "security";
    return "unknown";
}

static std::string required_model_for_subsystem(const std::string& subsystem) {
    if (subsystem == "file") return "file object, path, sharing, metadata, and IO model";
    if (subsystem == "registry") return "registry hive, key, value, and notification model";
    if (subsystem == "memory") return "virtual memory, section, mapping, and protection model";
    if (subsystem == "process") return "process object and process information model";
    if (subsystem == "thread") return "thread object, scheduling, context, and lifecycle model";
    if (subsystem == "sync") return "scheduler wait, dispatcher object, timeout, and alertability model";
    if (subsystem == "time") return "deterministic time and performance counter model";
    if (subsystem == "alpc") return "ALPC port and message model";
    if (subsystem == "gui_win32k") return "win32k GUI/user/GDI syscall model";
    if (subsystem == "security") return "token, access check, security descriptor, and audit model";
    return "version-specific syscall semantic model";
}

static std::string canonical_status(uint64_t status) {
    if (status == 0) return "ntstatus:success";
    if ((status & 0xffffffff00000000ull) == 0 && (status & 0x80000000u)) return "ntstatus:failure";
    if ((status & 0xffffffff00000000ull) == 0 && (status & 0x40000000u)) return "ntstatus:informational_or_warning";
    return "raw-return";
}

static std::wstring read_remote_unicode(HANDLE process, const MemoryReader& mr, uint64_t unicodeAddress, uint64_t maxChars = 32768) {
    (void)process;
    if (!unicodeAddress) return L"";
    RemoteUnicodeString us{};
    if (!mr.read_exact(unicodeAddress, &us, sizeof(us)) || !us.Buffer || !us.Length) return L"";
    uint64_t bytes = std::min<uint64_t>(us.Length, maxChars * sizeof(wchar_t));
    MemoryRead r = mr.read(us.Buffer, bytes, bytes);
    if (r.status != 0 || r.bytes.empty()) return L"";
    size_t chars = r.bytes.size() / sizeof(wchar_t);
    return std::wstring(reinterpret_cast<const wchar_t*>(r.bytes.data()), chars);
}

static std::string query_local_object_string(HANDLE handle, OBJECT_INFORMATION_CLASS_LOCAL infoClass) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = reinterpret_cast<NtQueryObjectFn>(ntdll ? GetProcAddress(ntdll, "NtQueryObject") : nullptr);
    if (!fn) return "";
    ULONG needed = 0;
    LONG st = fn(handle, infoClass, nullptr, 0, &needed);
    if (!needed) needed = 4096;
    std::vector<uint8_t> buf(needed + 1024);
    st = fn(handle, infoClass, buf.data(), static_cast<ULONG>(buf.size()), &needed);
    if (st < 0) return "";
    auto* us = reinterpret_cast<RemoteUnicodeString*>(buf.data());
    if (!us->Length || !us->Buffer) return "";
    auto base = reinterpret_cast<uintptr_t>(buf.data());
    auto ptr = static_cast<uintptr_t>(us->Buffer);
    if (ptr < base || ptr + us->Length > base + buf.size()) return "";
    std::wstring w(reinterpret_cast<const wchar_t*>(ptr), us->Length / sizeof(wchar_t));
    return narrow(w);
}

static bool duplicate_child_handle(HANDLE process, uint64_t childHandle, HANDLE& out) {
    out = nullptr;
    if (!childHandle || childHandle == UINT64_MAX) return false;
    return DuplicateHandle(process, reinterpret_cast<HANDLE>(childHandle), GetCurrentProcess(), &out, 0, FALSE, DUPLICATE_SAME_ACCESS) != FALSE;
}

static bool is_pseudo_handle(uint64_t h) {
    return h == UINT64_MAX || h == 0xfffffffffffffffeull || h == 0xfffffffffffffffdull;
}

static std::string pseudo_handle_name(uint64_t h) {
    if (h == UINT64_MAX) return "CurrentProcess";
    if (h == 0xfffffffffffffffeull) return "CurrentThread";
    if (h == 0xfffffffffffffffdull) return "CurrentProcessToken";
    return "";
}

static std::string query_child_handle_type(HANDLE process, uint64_t childHandle) {
    HANDLE dup = nullptr;
    if (!duplicate_child_handle(process, childHandle, dup)) return "";
    std::string type = query_local_object_string(dup, ObjectTypeInformationLocal);
    CloseHandle(dup);
    return type;
}

static std::string query_child_handle_name(HANDLE process, uint64_t childHandle) {
    HANDLE dup = nullptr;
    if (!duplicate_child_handle(process, childHandle, dup)) return "";
    std::string name = query_local_object_string(dup, ObjectNameInformationLocal);
    CloseHandle(dup);
    return name;
}

static bool thread_allowed(const TraceState& s, DWORD tid) {
    std::wstring p = lower_w(s.opt.threads);
    if (p.empty() || p == L"all") return true;
    if (p == L"main") return tid == s.mainTid;
    if (p.rfind(L"tid:", 0) == 0) {
        std::wstring rest = p.substr(4);
        size_t start = 0;
        while (start <= rest.size()) {
            size_t comma = rest.find(L',', start);
            if (comma == std::wstring::npos) comma = rest.size();
            bool ok = false;
            uint64_t v = parse_u64(rest.substr(start, comma - start), &ok);
            if (ok && static_cast<DWORD>(v) == tid) return true;
            start = comma + 1;
        }
        return false;
    }
    return true;
}

static std::wstring path_from_file_handle(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return L"";
    wchar_t buf[32768]{};
    DWORD n = GetFinalPathNameByHandleW(h, buf, static_cast<DWORD>(std::size(buf)), FILE_NAME_NORMALIZED);
    if (n && n < std::size(buf)) return std::wstring(buf, n);
    return L"";
}

static std::wstring image_name_from_debug_info(HANDLE process, LPVOID lpImageName, BOOL unicode) {
    if (!process || !lpImageName) return L"";
    uint64_t remoteString = 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, lpImageName, &remoteString, sizeof(remoteString), &got) || got != sizeof(remoteString) || !remoteString) return L"";
    if (unicode) {
        wchar_t buf[4096]{};
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(remoteString), buf, sizeof(buf) - sizeof(wchar_t), &got)) return L"";
        buf[(std::min<SIZE_T>(got, sizeof(buf) - sizeof(wchar_t))) / sizeof(wchar_t)] = 0;
        return buf;
    }
    char buf[4096]{};
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(remoteString), buf, sizeof(buf) - 1, &got)) return L"";
    buf[std::min<SIZE_T>(got, sizeof(buf) - 1)] = 0;
    return widen(buf);
}

static uint32_t remote_image_size(HANDLE process, uint64_t base) {
    if (!process || !base) return 0;
    IMAGE_DOS_HEADER dos{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), &dos, sizeof(dos), &got) || got != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS64 nt{};
    uint64_t ntAddr = base + static_cast<uint32_t>(dos.e_lfanew);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(ntAddr), &nt, sizeof(nt), &got) || got < offsetof(IMAGE_NT_HEADERS64, OptionalHeader) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt.OptionalHeader.SizeOfImage;
}

static uint64_t remote_image_entry(HANDLE process, uint64_t base) {
    if (!process || !base) return 0;
    IMAGE_DOS_HEADER dos{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), &dos, sizeof(dos), &got) || got != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS64 nt{};
    uint64_t ntAddr = base + static_cast<uint32_t>(dos.e_lfanew);
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(ntAddr), &nt, sizeof(nt), &got) || got < offsetof(IMAGE_NT_HEADERS64, OptionalHeader) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    return base + nt.OptionalHeader.AddressOfEntryPoint;
}

static void write_prototypes(TraceState& s) {
    for (const auto& [name, p] : s.protos.all()) {
        TCWT_SYSCALL_PROTOTYPE hp{};
        hp.prototype_id = p.id;
        hp.name_sid = s.writer.sid(name);
        hp.return_type_sid = s.writer.sid("NTSTATUS");
        hp.arg_count = static_cast<uint32_t>(p.args.size());
        std::vector<uint8_t> payload;
        append_pod(payload, hp);
        for (size_t i = 0; i < p.args.size(); ++i) {
            TCWT_ARG_PROTOTYPE ap{};
            ap.name_sid = s.writer.sid(p.args[i].name);
            ap.type_sid = s.writer.sid(p.args[i].type);
            ap.semantic_sid = s.writer.sid(p.args[i].semantic);
            ap.index = static_cast<uint16_t>(i);
            ap.direction = p.args[i].direction;
            ap.location_hint = i == 0 ? TCWT_LOC_R10 : i == 1 ? TCWT_LOC_RDX : i == 2 ? TCWT_LOC_R8 : i == 3 ? TCWT_LOC_R9 : TCWT_LOC_STACK;
            ap.decode_policy = p.args[i].decode_policy;
            ap.size_from_arg = p.args[i].size_from_arg;
            ap.count_from_arg = -1;
            append_pod(payload, ap);
        }
        s.writer.write_record(TCWT_REC_SYSCALL_PROTOTYPE, payload);
    }
}

static void write_arg_db_source(TraceState& s, const std::wstring& path, const std::string& format) {
    std::vector<uint8_t> bytes;
    std::string sourceName;
    if (path.empty()) {
        sourceName = "builtin:tc-win-multitest-prototypes-v2";
        bytes.assign(sourceName.begin(), sourceName.end());
    } else {
        std::ifstream in(path, std::ios::binary);
        if (!in) return;
        bytes.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        sourceName = narrow(path);
    }
    TCWT_ARG_DB_SOURCE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.path_sid = s.writer.sid(sourceName);
    r.format_sid = s.writer.sid(format.empty() ? "builtin" : format);
    r.file_size = bytes.size();
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_ARG_DB_SOURCE, p);
}

static void write_simple_string_record(TcwtWriter& writer, uint16_t type, const std::string& tag, uint32_t a = 0, uint64_t b = 0) {
    std::vector<uint8_t> p;
    append_pod(p, a);
    append_pod(p, b);
    append_u32_string(p, tag);
    writer.write_record(type, p);
}

static const LiveModule* find_module_for_address(const TraceState& s, uint64_t address) {
    const LiveModule* best = nullptr;
    for (const auto& [base, lm] : s.liveModules) {
        if (!lm.loaded || !lm.info.base || !lm.info.size) continue;
        uint64_t end = lm.info.base + lm.info.size;
        if (address >= lm.info.base && address < end) {
            if (!best || lm.info.base > best->info.base) best = &lm;
        }
    }
    return best;
}

static std::string classify_address(const TraceState& s, uint64_t address);
static void write_barrier_focus_link(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, const std::string& category, const std::string& label, uint64_t rip = 0, uint64_t address = 0, uint64_t blobId = 0, uint64_t objectId = 0, uint64_t heapBase = 0, uint64_t helperChainId = 0, uint64_t fieldOffset = 0, uint64_t value = 0);
static uint64_t remote_process_heap(TraceState& s, uint64_t* pebOut = nullptr);
static uint64_t write_recognized_structure(TraceState& s, DWORD tid, uint64_t boundaryIndex, const std::string& kind, uint64_t baseAddress, uint64_t ownerObjectId = 0, uint64_t ownerHeapBase = 0);
static void write_write_provenance(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, uint64_t dest, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, uint64_t writerRip, const std::string& sourceKind, uint64_t helperChainId = 0);
static void write_decision_hotspot(TraceState& s, DWORD tid, uint64_t boundaryIndex, const std::string& kind, uint64_t primaryRip, const std::string& summary, uint64_t relatedHeapBase = 0, uint64_t relatedObjectId = 0);

static void fill_module_fields(const TraceState& s, uint64_t rip, uint64_t& moduleId, uint64_t& moduleBase, uint64_t& moduleOffset) {
    moduleId = 0;
    moduleBase = 0;
    moduleOffset = 0;
    if (auto* m = find_module_for_address(s, rip)) {
        moduleId = m->info.id;
        moduleBase = m->info.base;
        moduleOffset = rip - m->info.base;
    }
}

static uint64_t write_decision_call_stack(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, const CONTEXT& ctx, const std::string& phase) {
    uint64_t callStackId = ++s.nextCallStackId;
    MemoryReader mr(s.process);
    uint64_t rsp = ctx.Rsp;
    uint64_t rbp = ctx.Rbp;
    for (uint32_t i = 0; i < 16; ++i) {
        TCWT_DECISION_CALL_STACK r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.call_stack_id = callStackId;
        r.boundary_index = boundaryIndex;
        r.step_index = stepIndex;
        r.pid = s.pid;
        r.tid = tid;
        r.phase_sid = s.writer.sid(phase);
        r.frame_index = i;
        r.rsp = rsp + static_cast<uint64_t>(i) * sizeof(uint64_t);
        r.rbp = rbp;
        bool ok = true;
        if (i == 0) {
            r.rip = ctx.Rip;
            r.rsp = rsp;
        } else {
            ok = mr.read_exact(rsp + static_cast<uint64_t>(i - 1) * sizeof(uint64_t), &r.rip, sizeof(r.rip));
        }
        fill_module_fields(s, r.rip, r.module_id, r.module_base, r.module_offset);
        r.unwind_status_sid = s.writer.sid(ok && r.rip ? (i == 0 ? "context" : "stack-scan") : "stack-read-failed");
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_DECISION_CALL_STACK, p);
        if (!ok) break;
    }
    return callStackId;
}

static void remember_decision_rip(TraceState& s, uint64_t rip) {
    if (!rip) return;
    s.decisionRipHistory.push_back(rip);
    while (s.decisionRipHistory.size() > 16) s.decisionRipHistory.pop_front();
}

static bool decode_conditional_branch(uint64_t rip, const std::vector<uint8_t>& code, uint64_t& fallthrough, uint64_t& takenTarget) {
    if (code.size() >= 2 && code[0] >= 0x70 && code[0] <= 0x7f) {
        int8_t rel = static_cast<int8_t>(code[1]);
        fallthrough = rip + 2;
        takenTarget = static_cast<uint64_t>(static_cast<int64_t>(fallthrough) + rel);
        return true;
    }
    if (code.size() >= 6 && code[0] == 0x0f && code[1] >= 0x80 && code[1] <= 0x8f) {
        int32_t rel = 0;
        memcpy(&rel, code.data() + 2, sizeof(rel));
        fallthrough = rip + 6;
        takenTarget = static_cast<uint64_t>(static_cast<int64_t>(fallthrough) + rel);
        return true;
    }
    return false;
}

static void remember_decision_branch(TraceState& s, uint64_t stepIndex, uint64_t ripBefore, uint64_t ripAfter, const MemoryReader& mr) {
    auto code = mr.read(ripBefore, 8, 8);
    uint64_t fallthrough = 0;
    uint64_t takenTarget = 0;
    if (!decode_conditional_branch(ripBefore, code.bytes, fallthrough, takenTarget)) return;
    DecisionBranchSample b{};
    b.step_index = stepIndex;
    b.rip = ripBefore;
    b.fallthrough = fallthrough;
    b.taken_target = takenTarget;
    b.was_taken = ripAfter == takenTarget;
    s.decisionBranches.push_back(b);
    while (s.decisionBranches.size() > 32) s.decisionBranches.pop_front();
}

static void write_decision_rip_window_row(TraceState& s, DWORD tid, uint64_t callStackId, uint64_t boundaryIndex, uint64_t stepIndex, int32_t orderIndex, const std::string& phase, uint64_t rip) {
    TCWT_DECISION_RIP_WINDOW r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_stack_id = callStackId;
    r.boundary_index = boundaryIndex;
    r.step_index = stepIndex;
    r.order_index = orderIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.phase_sid = s.writer.sid(phase);
    r.rip = rip;
    fill_module_fields(s, rip, r.module_id, r.module_base, r.module_offset);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_DECISION_RIP_WINDOW, p);
}

static void write_decision_pre_syscall_windows(TraceState& s, DWORD tid, uint64_t callStackId, uint64_t boundaryIndex) {
    int32_t order = -static_cast<int32_t>(s.decisionRipHistory.size());
    for (uint64_t rip : s.decisionRipHistory) {
        write_decision_rip_window_row(s, tid, callStackId, boundaryIndex, 0, order++, "pre-entry", rip);
    }
    int32_t branchOrder = -static_cast<int32_t>(s.decisionBranches.size());
    for (const auto& b : s.decisionBranches) {
        TCWT_DECISION_BRANCH r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.call_stack_id = callStackId;
        r.boundary_index = boundaryIndex;
        r.step_index = b.step_index;
        r.order_from_syscall = branchOrder++;
        r.pid = s.pid;
        r.tid = tid;
        r.rip = b.rip;
        fill_module_fields(s, b.rip, r.module_id, r.module_base, r.module_offset);
        r.fallthrough_target = b.fallthrough;
        r.taken_target = b.taken_target;
        r.was_taken = b.was_taken ? 1u : 0u;
        r.operand_blob_id = b.operand_blob_id;
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_DECISION_BRANCH, p);
        write_decision_hotspot(s, tid, boundaryIndex, "conditional-branch", b.rip, b.was_taken ? "conditional branch taken before syscall" : "conditional branch not taken before syscall", remote_process_heap(s));
    }
}

static uint64_t remote_process_heap(TraceState& s, uint64_t* pebOut) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qpi = reinterpret_cast<NtQueryInformationProcessFn>(ntdll ? GetProcAddress(ntdll, "NtQueryInformationProcess") : nullptr);
    if (!qpi) return 0;
    ProcessBasicInfoLocal pbi{};
    ULONG ret = 0;
    if (qpi(s.process, 0, &pbi, sizeof(pbi), &ret) < 0 || !pbi.PebBaseAddress) return 0;
    if (pebOut) *pebOut = pbi.PebBaseAddress;
    MemoryReader mr(s.process);
    uint64_t heap = 0;
    mr.read_exact(pbi.PebBaseAddress + 0x30, &heap, sizeof(heap));
    return heap;
}

static uint64_t remote_teb_for_thread(TraceState& s, DWORD tid) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qti = reinterpret_cast<NtQueryInformationThreadFn>(ntdll ? GetProcAddress(ntdll, "NtQueryInformationThread") : nullptr);
    auto it = s.threads.find(tid);
    if (!qti || it == s.threads.end() || !it->second.handle) return 0;
    ThreadBasicInfoLocal tbi{};
    ULONG ret = 0;
    if (qti(it->second.handle, 0, &tbi, sizeof(tbi), &ret) < 0) return 0;
    return tbi.TebBaseAddress;
}

static std::string classify_heap_value(TraceState& s, uint64_t value) {
    return classify_address(s, value);
}

static void write_heap_snapshot_fields(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, const std::string& phase) {
    uint64_t heap = remote_process_heap(s);
    if (!heap) return;
    write_recognized_structure(s, tid, boundaryIndex, "ProcessHeap", heap, 0, heap);
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t regionSize = 0;
    if (VirtualQueryEx(s.process, reinterpret_cast<LPCVOID>(heap), &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT) {
        regionSize = mbi.RegionSize;
    }
    s.betweenTraceHeapBase = heap;
    s.betweenTraceHeapRegionSize = regionSize;
    MemoryReader mr(s.process);
    for (uint64_t off = 0; off < 0x800; off += sizeof(uint64_t)) {
        uint64_t value = 0;
        if (!mr.read_exact(heap + off, &value, sizeof(value))) continue;
        TCWT_HEAP_SNAPSHOT_FIELD r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.boundary_index = boundaryIndex;
        r.step_index = stepIndex;
        r.pid = s.pid;
        r.tid = tid;
        r.phase_sid = s.writer.sid(phase);
        r.value_kind_sid = s.writer.sid("u64");
        r.heap_base = heap;
        r.heap_region_size = regionSize;
        r.field_offset = off;
        r.value = value;
        r.classification_sid = s.writer.sid(classify_heap_value(s, value));
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_HEAP_SNAPSHOT_FIELD, p);
        if (phase == "between-start") s.heapFieldValues[off] = {value, true};
    }
}

static bool is_between_heap_address(const TraceState& s, uint64_t address) {
    return s.betweenTraceHeapBase && s.betweenTraceHeapRegionSize &&
           address >= s.betweenTraceHeapBase && address < s.betweenTraceHeapBase + s.betweenTraceHeapRegionSize;
}

static void write_heap_field_event(TraceState& s, DWORD tid, uint64_t stepIndex, uint64_t fieldOffset, uint64_t oldValue, uint64_t newValue, uint64_t writerRip) {
    TCWT_HEAP_FIELD_EVENT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.heap_base = s.betweenTraceHeapBase;
    r.field_offset = fieldOffset;
    r.old_value = oldValue;
    r.new_value = newValue;
    r.writer_rip = writerRip;
    uint64_t base = 0;
    fill_module_fields(s, writerRip, r.writer_module_id, base, r.writer_module_offset);
    r.call_stack_id = s.betweenTraceCallStackId;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_HEAP_FIELD_EVENT, p);
    write_decision_hotspot(s, tid, s.betweenTraceBoundary, "heap-field-transition", writerRip, "tracked ProcessHeap field changed before syscall", s.betweenTraceHeapBase);
    write_barrier_focus_link(s, tid, s.betweenTraceBoundary, stepIndex, "heap_transitions", "heap-field", writerRip, s.betweenTraceHeapBase + fieldOffset, 0, 0, s.betweenTraceHeapBase, s.betweenTraceCallStackId, fieldOffset, newValue);
}

static void write_heap_write_event(TraceState& s, DWORD tid, uint64_t stepIndex, uint64_t destination, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, uint64_t writerRip, const std::string& sourceKind) {
    TCWT_HEAP_WRITE_EVENT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.destination_address = destination;
    r.size = size;
    r.before_blob_id = beforeBlob;
    r.after_blob_id = afterBlob;
    r.writer_rip = writerRip;
    uint64_t base = 0;
    fill_module_fields(s, writerRip, r.writer_module_id, base, r.writer_module_offset);
    r.write_source_kind_sid = s.writer.sid(sourceKind);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_HEAP_WRITE_EVENT, p);
    write_write_provenance(s, tid, s.betweenTraceBoundary, stepIndex, destination, size, beforeBlob, afterBlob, writerRip, sourceKind, s.betweenTraceCallStackId);
}

static void write_loader_state(TraceState& s, DWORD tid, uint64_t boundaryIndex) {
    for (const auto& [_, lm] : s.liveModules) {
        if (!lm.loaded) continue;
        TCWT_LOADER_STATE r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.boundary_index = boundaryIndex;
        r.pid = s.pid;
        r.tid = tid;
        r.module_id = lm.info.id;
        r.base = lm.info.base;
        r.size = lm.info.size;
        r.load_count = lm.loadSeq;
        r.flags32 = (lm.info.isNtdll ? 1u : 0u) | (lm.info.isWin32u ? 2u : 0u);
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_LOADER_STATE, p);
    }
}

static std::string loader_target_kind(TraceState& s, DWORD tid, uint64_t address) {
    uint64_t peb = 0;
    remote_process_heap(s, &peb);
    uint64_t teb = remote_teb_for_thread(s, tid);
    if (peb && address >= peb && address < peb + 0x1000) return "PEB";
    if (teb && address >= teb && address < teb + 0x1000) return "TEB";
    for (const auto& [_, lm] : s.liveModules) {
        if (!lm.loaded || !lm.info.base || !lm.info.size) continue;
        if (address >= lm.info.base && address < lm.info.base + lm.info.size) {
            if (lm.info.isNtdll) return "ntdll-global";
            return "module-image";
        }
    }
    return "";
}

static void write_loader_write_event(TraceState& s, DWORD tid, uint64_t stepIndex, const std::string& targetKind, uint64_t address, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, uint64_t writerRip) {
    if (targetKind.empty()) return;
    TCWT_LOADER_WRITE_EVENT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.target_kind_sid = s.writer.sid(targetKind);
    r.target_address = address;
    r.size = size;
    r.before_blob_id = beforeBlob;
    r.after_blob_id = afterBlob;
    r.writer_rip = writerRip;
    uint64_t base = 0;
    fill_module_fields(s, writerRip, r.writer_module_id, base, r.writer_module_offset);
    r.call_stack_id = s.betweenTraceCallStackId;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_LOADER_WRITE_EVENT, p);
    write_write_provenance(s, tid, s.betweenTraceBoundary, stepIndex, address, size, beforeBlob, afterBlob, writerRip, targetKind, s.betweenTraceCallStackId);
    write_decision_hotspot(s, tid, s.betweenTraceBoundary, "loader-private-write", writerRip, "write to loader/private process state", remote_process_heap(s));
}

static bool is_focus_boundary(uint64_t boundaryIndex) {
    return boundaryIndex == 67 || boundaryIndex == 68;
}

static void write_barrier_focus_link(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, const std::string& category, const std::string& label, uint64_t rip, uint64_t address, uint64_t blobId, uint64_t objectId, uint64_t heapBase, uint64_t helperChainId, uint64_t fieldOffset, uint64_t value) {
    if (!is_focus_boundary(boundaryIndex)) return;
    TCWT_BARRIER_FOCUS_LINK r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = boundaryIndex;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.focus_sid = s.writer.sid("easygui_67_68");
    r.category_sid = s.writer.sid(category);
    r.label_sid = s.writer.sid(label);
    r.rip = rip;
    r.address = address;
    r.blob_id = blobId;
    r.related_object_id = objectId;
    r.related_heap_base = heapBase;
    r.helper_chain_id = helperChainId;
    r.field_offset = fieldOffset;
    r.value = value;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BARRIER_FOCUS_LINK, p);
}

static uint64_t write_recognized_structure(TraceState& s, DWORD tid, uint64_t boundaryIndex, const std::string& kind, uint64_t baseAddress, uint64_t ownerObjectId, uint64_t ownerHeapBase) {
    if (!baseAddress) return 0;
    auto it = s.structureIdsByAddress.find(baseAddress);
    if (it != s.structureIdsByAddress.end()) return it->second;
    uint64_t id = ++s.nextStructureId;
    s.structureIdsByAddress[baseAddress] = id;
    TCWT_RECOGNIZED_STRUCTURE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.structure_id = id;
    r.first_boundary_index = boundaryIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.structure_kind_sid = s.writer.sid(kind);
    r.base_address = baseAddress;
    r.owner_object_id = ownerObjectId;
    r.owner_heap_base = ownerHeapBase;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_RECOGNIZED_STRUCTURE, p);
    return id;
}

static void write_write_provenance(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, uint64_t dest, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, uint64_t writerRip, const std::string& sourceKind, uint64_t helperChainId) {
    TCWT_WRITE_PROVENANCE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = boundaryIndex;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.destination_address = dest;
    r.size = size;
    r.before_blob_id = beforeBlob;
    r.after_blob_id = afterBlob;
    r.writer_rip = writerRip;
    uint64_t moduleBase = 0;
    fill_module_fields(s, writerRip, r.writer_module_id, moduleBase, r.writer_module_offset);
    r.write_source_kind_sid = s.writer.sid(sourceKind);
    r.helper_chain_id = helperChainId ? helperChainId : s.betweenTraceCallStackId;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_WRITE_PROVENANCE, p);
}

static void write_decision_hotspot(TraceState& s, DWORD tid, uint64_t boundaryIndex, const std::string& kind, uint64_t primaryRip, const std::string& summary, uint64_t relatedHeapBase, uint64_t relatedObjectId) {
    TCWT_DECISION_HOTSPOT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = boundaryIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.hotspot_kind_sid = s.writer.sid(kind);
    r.summary_string_sid = s.writer.sid(summary);
    r.primary_rip = primaryRip;
    uint64_t moduleBase = 0;
    fill_module_fields(s, primaryRip, r.module_id, moduleBase, r.module_offset);
    r.related_heap_base = relatedHeapBase;
    r.related_object_id = relatedObjectId;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_DECISION_HOTSPOT, p);
}

static uint64_t write_helper_chain(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t syscallIndex, const CONTEXT& ctx) {
    uint64_t chainId = ++s.nextHelperChainId;
    MemoryReader mr(s.process);
    uint64_t frames[8]{};
    frames[0] = ctx.Rip;
    for (uint32_t i = 1; i < 8; ++i) {
        mr.read_exact(ctx.Rsp + static_cast<uint64_t>(i - 1) * sizeof(uint64_t), &frames[i], sizeof(uint64_t));
    }
    for (uint32_t depth = 0; depth < 8; ++depth) {
        if (!frames[depth]) continue;
        TCWT_HELPER_CHAIN r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.boundary_index = boundaryIndex;
        r.syscall_index = syscallIndex;
        r.helper_chain_id = chainId;
        r.pid = s.pid;
        r.tid = tid;
        r.depth = depth;
        r.rip = frames[depth];
        uint64_t moduleBase = 0;
        fill_module_fields(s, r.rip, r.module_id, moduleBase, r.module_offset);
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_HELPER_CHAIN, p);
        if (depth == 0) write_decision_hotspot(s, tid, boundaryIndex, "helper-chain", r.rip, "helper chain captured for syscall boundary", remote_process_heap(s));
        write_barrier_focus_link(s, tid, boundaryIndex, 0, "helper_chains", "helper-frame", r.rip, 0, 0, 0, 0, chainId);
    }
    return chainId;
}

static void write_helper_alloc_context(TraceState& s, const ThreadState& t, DWORD tid, uint64_t boundaryIndex, uint64_t helperChainId) {
    if (!helperChainId) return;
    uint64_t helperRip = t.entry.before.rip;
    uint64_t helperModuleId = 0;
    uint64_t helperModuleBase = 0;
    uint64_t helperModuleOffset = 0;
    fill_module_fields(s, helperRip, helperModuleId, helperModuleBase, helperModuleOffset);
    uint64_t heapBase = remote_process_heap(s);
    for (const auto& ca : t.entry.captures) {
        TCWT_HELPER_ALLOC_CONTEXT r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.boundary_index = boundaryIndex;
        r.helper_chain_id = helperChainId;
        r.pid = s.pid;
        r.tid = tid;
        r.helper_rip = helperRip;
        r.helper_module_id = helperModuleId;
        r.helper_module_offset = helperModuleOffset;
        r.arg_index = ca.rec.index;
        r.arg_name_sid = s.writer.sid(ca.proto.name);
        r.raw_value = ca.rec.raw_value_before;
        r.pointee_blob_id = ca.rec.pointee_before.blob_id ? ca.rec.pointee_before.blob_id : ca.rec.pointee_after.blob_id;
        r.related_heap_base = heapBase;
        if (ca.rec.value_kind == TCWT_VAL_HANDLE) {
            auto it = s.handleObjects.find(ca.rec.raw_value_before);
            if (it != s.handleObjects.end()) r.related_object_id = it->second;
        }
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_HELPER_ALLOC_CONTEXT, p);
        if (r.pointee_blob_id) {
            write_barrier_focus_link(s, tid, boundaryIndex, 0, "focused_blobs", ca.proto.name, helperRip, r.raw_value, r.pointee_blob_id, r.related_object_id, heapBase, helperChainId);
        }
    }
}

static void write_pointer_semantic(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, const std::string& sourceKind, uint64_t sourceAddress, uint64_t sourceRip, uint64_t pointerValue, uint64_t regionBase, uint64_t regionSize, const std::string& classification, uint64_t objectId, uint64_t structureId, uint64_t blobId) {
    TCWT_POINTER_SEMANTIC r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = boundaryIndex;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.source_kind_sid = s.writer.sid(sourceKind);
    r.classification_sid = s.writer.sid(classification);
    r.source_address = sourceAddress;
    r.source_rip = sourceRip;
    r.pointer_value = pointerValue;
    r.region_base = regionBase;
    r.region_size = regionSize;
    r.object_id = objectId;
    r.structure_id = structureId;
    r.blob_id = blobId;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_POINTER_SEMANTIC, p);
    write_barrier_focus_link(s, tid, boundaryIndex, stepIndex, "object_reads", sourceKind, sourceRip, pointerValue, blobId, objectId, remote_process_heap(s), 0, 0, pointerValue);
}

static void write_focus_blob(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, const std::string& label, uint64_t address, uint64_t size, uint64_t rip = 0) {
    if (!is_focus_boundary(boundaryIndex) || !address || !size) return;
    MemoryReader mr(s.process);
    auto read = mr.read(address, size, size);
    auto blob = s.writer.write_blob_ex(address, read.requested, read.status, read.bytes, "barrier-focus", label);
    write_barrier_focus_link(s, tid, boundaryIndex, stepIndex, "focused_blobs", label, rip, address, blob.blob_id, 0, remote_process_heap(s), 0, 0, address);
}

static void write_focus_heap_nodes(TraceState& s, DWORD tid, uint64_t boundaryIndex) {
    uint64_t heap = remote_process_heap(s);
    if (!heap || !is_focus_boundary(boundaryIndex)) return;
    const uint64_t offsets[] = {0x1d30, 0x1d90, 0x1e50, 0x1ed0, 0x1f10, 0x2060};
    for (uint64_t off : offsets) {
        write_focus_blob(s, tid, boundaryIndex, 0, "heap+" + std::to_string(off), heap + off, 0x100);
    }
}

static void write_thread_timeline(TraceState& s, DWORD tid, uint64_t callId, const std::string& event, const std::string& detail = "") {
    TCWT_THREAD_TIMELINE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.event_id = ++s.nextTimelineEvent;
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.thread_seq = s.threads[tid].seq;
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.event_sid = s.writer.sid(event);
    r.detail_sid = s.writer.sid(detail);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_THREAD_TIMELINE, p);
}

static void write_transition_event(TraceState& s, DWORD tid, uint64_t callId, uint64_t rip, uint64_t target, const std::string& kind, const std::string& detail) {
    TCWT_TRANSITION_EVENT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.event_id = ++s.nextTimelineEvent;
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.rip = rip;
    r.target = target;
    r.kind_sid = s.writer.sid(kind);
    r.detail_sid = s.writer.sid(detail);
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_TRANSITION_EVENT, p);
}

static uint64_t pre_trace_stack_bytes(const TraceState& s) {
    return s.opt.stackBytes ? s.opt.stackBytes : 512;
}

static TCWT_BLOB_REF capture_pre_trace_stack(TraceState& s, const MemoryReader& mr, uint64_t rsp, const std::string& reason) {
    uint64_t bytes = pre_trace_stack_bytes(s);
    if (!bytes) return {};
    auto r = mr.read(rsp, bytes, bytes);
    return s.writer.write_blob_ex(rsp, r.requested, r.status, r.bytes, reason, "pre-syscall-stack");
}

static void write_pre_syscall_memory_write(TraceState& s, uint64_t stepIndex, DWORD tid, uint64_t address, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, const std::string& kind, const std::string& source) {
    TCWT_PRE_SYSCALL_MEMORY_WRITE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.preTraceId;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.destination_address = address;
    r.size = size;
    r.before_blob_id = beforeBlob;
    r.after_blob_id = afterBlob;
    r.kind_sid = s.writer.sid(kind);
    r.source_sid = s.writer.sid(source);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_PRE_SYSCALL_MEMORY_WRITE, p);
}

static void write_pre_syscall_trace_begin(TraceState& s, DWORD tid, const CONTEXT& c, const TCWT_BLOB_REF& stack) {
    TCWT_PRE_SYSCALL_TRACE_BEGIN r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.preTraceId;
    r.pid = s.pid;
    r.tid = tid;
    r.exe_base = s.exeBase;
    r.exe_entry_rip = s.exeEntryRip;
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.initial_stack_blob_id = stack.blob_id;
    r.reason_sid = s.writer.sid("exe-entry");
    r.context = context_from_win(c);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_PRE_SYSCALL_TRACE_BEGIN, p);
}

static void write_pre_syscall_trace_step(TraceState& s, DWORD tid, uint64_t stepIndex, const TCWT_CONTEXT_X64& before, const TCWT_CONTEXT_X64& after, const TCWT_BLOB_REF& stackBefore, const TCWT_BLOB_REF& stackAfter, const std::string& event) {
    TCWT_PRE_SYSCALL_TRACE_STEP r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.preTraceId;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.rip_before = before.rip;
    r.rip_after = after.rip;
    if (auto* m = find_module_for_address(s, after.rip)) {
        r.module_id = m->info.id;
        r.module_base = m->info.base;
        r.module_offset = after.rip - m->info.base;
        r.module_path_sid = s.writer.sid(narrow(m->info.path));
    }
    r.stack_before_blob_id = stackBefore.blob_id;
    r.stack_after_blob_id = stackAfter.blob_id;
    r.event_sid = s.writer.sid(event);
    r.context_before = before;
    r.context_after = after;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_PRE_SYSCALL_TRACE_STEP, p);
}

static void write_pre_syscall_trace_end(TraceState& s, DWORD tid, const CONTEXT& c, uint64_t siteId, uint64_t siteAddress, uint32_t syscallNumber, const std::string& syscallName, const TCWT_BLOB_REF& stack, const std::string& reason) {
    TCWT_PRE_SYSCALL_TRACE_END r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.preTraceId;
    r.step_count = s.preTraceStep;
    r.pid = s.pid;
    r.tid = tid;
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.first_syscall_site_id = siteId;
    r.first_syscall_address = siteAddress;
    r.first_syscall_number = syscallNumber;
    r.first_syscall_name_sid = s.writer.sid(syscallName);
    r.reason_sid = s.writer.sid(reason);
    r.final_stack_blob_id = stack.blob_id;
    r.context = context_from_win(c);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_PRE_SYSCALL_TRACE_END, p);
}

static TCWT_BLOB_REF capture_between_stack(TraceState& s, const MemoryReader& mr, uint64_t rsp, const std::string& reason) {
    uint64_t bytes = std::max<uint64_t>(pre_trace_stack_bytes(s), 0x4000);
    uint64_t start = rsp;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(s.process, reinterpret_cast<LPCVOID>(rsp), &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT) {
        uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        uint64_t end = base + mbi.RegionSize;
        start = rsp > 0x2000 ? rsp - 0x2000 : rsp;
        if (start < base) start = base;
        uint64_t wantEnd = std::min<uint64_t>(end, rsp + bytes);
        bytes = wantEnd > start ? wantEnd - start : bytes;
    }
    bytes = std::min<uint64_t>(bytes, 0x10000);
    if (!bytes) return {};
    auto r = mr.read(start, bytes, bytes);
    return s.writer.write_blob_ex(start, r.requested, r.status, r.bytes, reason, "between-syscall-stack-live-window");
}

static uint64_t context_reg_value(const TCWT_CONTEXT_X64& c, int reg) {
    switch (reg & 15) {
    case 0: return c.rax; case 1: return c.rcx; case 2: return c.rdx; case 3: return c.rbx;
    case 4: return c.rsp; case 5: return c.rbp; case 6: return c.rsi; case 7: return c.rdi;
    case 8: return c.r8; case 9: return c.r9; case 10: return c.r10; case 11: return c.r11;
    case 12: return c.r12; case 13: return c.r13; case 14: return c.r14; case 15: return c.r15;
    default: return 0;
    }
}

static std::string classify_address(const TraceState& s, uint64_t address) {
    if (!address) return "null";
    auto in_blob = [&](const TCWT_BLOB_REF& blob) {
        return blob.size && address >= blob.offset && address < blob.offset + blob.size;
    };
    if (in_blob(s.betweenTracePrevStack)) return "stack-pointer";
    for (const auto& [_, lm] : s.liveModules) {
        if (lm.loaded && lm.info.base && lm.info.size && address >= lm.info.base && address < lm.info.base + lm.info.size) {
            if (lm.info.isNtdll) return "ntdll-module-pointer";
            if (lm.info.base == s.exeBase) return "main-module-pointer";
            return "module-pointer";
        }
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(s.process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State != MEM_COMMIT) return "uncommitted-pointer";
        if (mbi.Type == MEM_PRIVATE) return "heap-or-private-pointer";
        if (mbi.Type == MEM_IMAGE) return "module-pointer";
        if (mbi.Type == MEM_MAPPED) return "mapped-pointer";
    }
    if (address <= 0xffffffffull) return "handle-like-or-scalar";
    return "plain-scalar";
}

static DecodedMemoryOperand decode_memory_operand(const TCWT_CONTEXT_X64& c, const std::vector<uint8_t>& code) {
    DecodedMemoryOperand out{};
    if (code.empty()) return out;
    size_t p = 0;
    bool rexW = false, rexB = false, rexX = false;
    uint8_t operandPrefix = 0;
    while (p < code.size()) {
        uint8_t b = code[p];
        if (b == 0x66) { operandPrefix = b; ++p; continue; }
        if (b >= 0x40 && b <= 0x4f) {
            rexW = (b & 0x08) != 0; rexX = (b & 0x02) != 0; rexB = (b & 0x01) != 0; ++p; continue;
        }
        if (b == 0xf2 || b == 0xf3 || b == 0xf0 || b == 0x67) { ++p; continue; }
        break;
    }
    if (p >= code.size()) return out;
    uint8_t op = code[p++];
    bool hasModrm = false, byteOp = false;
    out.access = "read";
    if (op == 0x8b || op == 0x8a || op == 0x0f) { hasModrm = true; out.access = "read"; byteOp = (op == 0x8a); }
    else if (op == 0x89 || op == 0x88 || op == 0xc7 || op == 0xc6) { hasModrm = true; out.access = "write"; byteOp = (op == 0x88 || op == 0xc6); }
    else if (op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2b || op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3b) { hasModrm = true; out.access = (op == 0x01 || op == 0x29 || op == 0x31) ? "readwrite" : "read"; }
    else if (op == 0xff || op == 0xfe) { hasModrm = true; out.access = "readwrite"; byteOp = (op == 0xfe); }
    else if (op == 0x8d) return out;
    else return out;
    if (op == 0x0f) {
        if (p >= code.size()) return out;
        uint8_t op2 = code[p++];
        if (op2 == 0xb6 || op2 == 0xb7 || op2 == 0xbe || op2 == 0xbf) { hasModrm = true; out.access = "read"; byteOp = (op2 == 0xb6 || op2 == 0xbe); }
        else return out;
    }
    if (!hasModrm || p >= code.size()) return out;
    uint8_t modrm = code[p++];
    uint8_t mod = modrm >> 6;
    if (mod == 3) return out;
    uint8_t rm = modrm & 7;
    int base = rm | (rexB ? 8 : 0);
    uint64_t effective = 0;
    int64_t disp = 0;
    int index = -1, scale = 1;
    if (rm == 4) {
        if (p >= code.size()) return out;
        uint8_t sib = code[p++];
        scale = 1 << (sib >> 6);
        uint8_t idx = (sib >> 3) & 7;
        uint8_t bas = sib & 7;
        if (idx != 4) index = idx | (rexX ? 8 : 0);
        base = bas | (rexB ? 8 : 0);
        if (mod == 0 && bas == 5) base = -1;
    } else if (mod == 0 && rm == 5) {
        base = -1;
    }
    if (mod == 1) {
        if (p >= code.size()) return out;
        disp = static_cast<int8_t>(code[p++]);
    } else if (mod == 2 || (mod == 0 && (rm == 5 || base == -1))) {
        if (p + 4 > code.size()) return out;
        int32_t d = 0; memcpy(&d, code.data() + p, 4); p += 4; disp = d;
    }
    if (base >= 0) effective += context_reg_value(c, base);
    else if (mod == 0 && rm == 5) effective += c.rip + p;
    if (index >= 0) effective += context_reg_value(c, index) * static_cast<uint64_t>(scale);
    effective = static_cast<uint64_t>(static_cast<int64_t>(effective) + disp);
    out.valid = effective != 0;
    out.effective = effective;
    out.size = byteOp ? 1 : (rexW ? 8 : (operandPrefix == 0x66 ? 2 : 4));
    if (op == 0xff) out.size = 8;
    out.baseReg = base;
    out.indexReg = index;
    out.scale = scale;
    out.displacement = disp;
    return out;
}

static void write_between_syscall_memory_write(TraceState& s, uint64_t stepIndex, DWORD tid, uint64_t address, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, const std::string& kind, const std::string& source) {
    TCWT_BETWEEN_SYSCALL_MEMORY_WRITE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.destination_address = address;
    r.size = size;
    r.before_blob_id = beforeBlob;
    r.after_blob_id = afterBlob;
    r.kind_sid = s.writer.sid(kind);
    r.source_sid = s.writer.sid(source);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_MEMORY_WRITE, p);
}

static void write_between_memory_access(TraceState& s, uint64_t stepIndex, DWORD tid, uint64_t rip, const DecodedMemoryOperand& op, const TCWT_BLOB_REF& before, const TCWT_BLOB_REF& after, const TCWT_BLOB_REF& instruction) {
    TCWT_BETWEEN_SYSCALL_MEMORY_ACCESS r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.rip = rip;
    r.effective_address = op.effective;
    r.size = op.size;
    r.before_blob_id = before.blob_id;
    r.after_blob_id = after.blob_id;
    r.access_kind_sid = s.writer.sid(op.access);
    r.classification_sid = s.writer.sid(classify_address(s, op.effective));
    r.base_reg = op.baseReg;
    r.index_reg = op.indexReg;
    r.scale = op.scale;
    r.displacement = op.displacement;
    r.instruction_blob_id = instruction.blob_id;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_MEMORY_ACCESS, p);
}

static void write_between_pointer_blob(TraceState& s, uint64_t stepIndex, DWORD tid, uint64_t pointer, const std::string& source, const std::string& accessKind) {
    if (!pointer) return;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(s.process, reinterpret_cast<LPCVOID>(pointer), &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_COMMIT || !readable_protect(mbi.Protect)) return;
    uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
    uint64_t offset = pointer > base ? pointer - base : 0;
    uint64_t captureBase = pointer;
    uint64_t maxForward = (base + mbi.RegionSize > pointer) ? (base + mbi.RegionSize - pointer) : 0;
    uint64_t captureSize = std::min<uint64_t>(maxForward, 4096);
    if (!captureSize) return;
    uint64_t rangeKeyBase = pointer & ~0xfffull;
    std::string key = std::to_string(s.betweenTraceBoundary) + ":" + std::to_string(rangeKeyBase) + ":" + source;
    if (!s.betweenSeenPointerRanges.insert(key).second) return;
    MemoryReader mr(s.process);
    auto read = mr.read(captureBase, captureSize, captureSize);
    TCWT_BLOB_REF blob = s.writer.write_blob_ex(captureBase, read.requested, read.status, read.bytes, "between-syscall-pointer-blob", source);
    TCWT_BETWEEN_SYSCALL_POINTER_BLOB r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.pointer_value = pointer;
    r.region_base = base;
    r.region_size = mbi.RegionSize;
    r.blob_id = blob.blob_id;
    r.source_sid = s.writer.sid(source);
    r.classification_sid = s.writer.sid(classify_address(s, pointer));
    r.access_kind_sid = s.writer.sid(accessKind);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_POINTER_BLOB, p);
    std::string classification = classify_address(s, pointer);
    std::string sourceKind = source.rfind("reg:", 0) == 0 ? "register" : (source.rfind("stack-slot:", 0) == 0 ? "stack slot" : source);
    write_pointer_semantic(s, tid, s.betweenTraceBoundary, stepIndex, sourceKind, 0, s.betweenTracePrevContext.rip, pointer, base, mbi.RegionSize, classification, 0, 0, blob.blob_id);
    if (is_focus_boundary(s.betweenTraceBoundary)) {
        if (source == "reg:rbx") {
            write_barrier_focus_link(s, tid, s.betweenTraceBoundary, stepIndex, "focused_blobs", "rbx-object", s.betweenTracePrevContext.rip, pointer, blob.blob_id, 0, remote_process_heap(s), 0, 0, pointer);
            write_focus_blob(s, tid, s.betweenTraceBoundary, stepIndex, "rbx+0x90", pointer + 0x90, 0x100, s.betweenTracePrevContext.rip);
            write_focus_blob(s, tid, s.betweenTraceBoundary, stepIndex, "rbx+0x170", pointer + 0x170, 0x100, s.betweenTracePrevContext.rip);
        } else if (source == "reg:rdi") {
            write_barrier_focus_link(s, tid, s.betweenTraceBoundary, stepIndex, "focused_blobs", "rdi", s.betweenTracePrevContext.rip, pointer, blob.blob_id, 0, remote_process_heap(s), 0, 0, pointer);
        }
    }
    (void)offset;
}

static void prepare_between_pending_access(TraceState& s, const MemoryReader& mr, const TCWT_CONTEXT_X64& c) {
    s.betweenPendingAccessValid = false;
    s.betweenPendingAccessBeforeBytes.clear();
    auto insn = mr.read(c.rip, 15, 15);
    TCWT_BLOB_REF insnBlob = s.writer.write_blob_ex(c.rip, insn.requested, insn.status, insn.bytes, "between-syscall-instruction-bytes", "instruction");
    DecodedMemoryOperand memop = decode_memory_operand(c, insn.bytes);
    if (!memop.valid || !memop.size || memop.size > 4096) return;
    auto before = mr.read(memop.effective, memop.size, memop.size);
    s.betweenPendingRip = c.rip;
    s.betweenPendingAccess = memop;
    s.betweenPendingAccessBefore = s.writer.write_blob_ex(memop.effective, before.requested, before.status, before.bytes, "between-memory-access-before", memop.access);
    s.betweenPendingAccessBeforeBytes = before.bytes;
    s.betweenPendingInstruction = insnBlob;
    s.betweenPendingAccessValid = true;
}

static void collect_between_memory_samples(TraceState& s, const MemoryReader& mr) {
    s.betweenTraceSamples.clear();
    auto capture_range = [&](uint64_t address, uint64_t size, const std::string& kind, const std::string& source) {
        if (!address || !size || s.betweenTraceSamples.size() >= 24) return;
        uint64_t cap = std::min<uint64_t>(size, 4096);
        auto r = mr.read(address, cap, cap);
        BetweenMemorySample sample{};
        sample.address = address;
        sample.size = r.requested;
        sample.before = s.writer.write_blob_ex(address, r.requested, r.status, r.bytes, "between-syscall-region-before", source);
        sample.kind = kind;
        sample.source = source;
        s.betweenTraceSamples.push_back(sample);
    };
    auto scan_module = [&](const LiveModule& lm, const std::string& kind, const std::string& source, bool privateOnly) {
        if (!lm.loaded || !lm.info.base || !lm.info.size) return;
        uint64_t end = lm.info.base + lm.info.size;
        uint64_t at = lm.info.base;
        uint32_t count = 0;
        while (at < end && count < 8 && s.betweenTraceSamples.size() < 24) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(s.process, reinterpret_cast<LPCVOID>(at), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
            uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            uint64_t regionEnd = base + mbi.RegionSize;
            uint64_t clippedEnd = std::min<uint64_t>(regionEnd, end);
            if (mbi.State == MEM_COMMIT && readable_protect(mbi.Protect) && (!privateOnly || mbi.Type == MEM_PRIVATE)) {
                capture_range(base, clippedEnd > base ? clippedEnd - base : 0, kind, source);
                ++count;
            }
            if (regionEnd <= at) break;
            at = regionEnd;
        }
    };
    for (const auto& [_, lm] : s.liveModules) {
        if (!lm.loaded) continue;
        if (lm.info.base == s.exeBase) scan_module(lm, "exe-import-thunk-or-writable-image", "exe-image-writable", false);
        if (lm.info.isNtdll) scan_module(lm, "ntdll-private-writable", "ntdll-private", true);
    }
}

static void write_between_syscall_trace_begin(TraceState& s, DWORD tid, const CONTEXT& c, const TCWT_BLOB_REF& stack) {
    TCWT_BETWEEN_SYSCALL_TRACE_BEGIN r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.from_call_id = s.betweenTraceFromCallId;
    r.from_global_syscall_seq = s.betweenTraceFromGlobalSeq;
    r.pid = s.pid;
    r.tid = tid;
    r.from_syscall_number = s.betweenTraceFromSyscallNumber;
    r.from_syscall_name_sid = s.writer.sid(s.betweenTraceFromSyscallName);
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.start_stack_blob_id = stack.blob_id;
    r.return_rip = c.Rip;
    r.reason_sid = s.writer.sid("post-syscall-return");
    r.context = context_from_win(c);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_TRACE_BEGIN, p);
}

static void write_between_syscall_trace_step(TraceState& s, DWORD tid, uint64_t stepIndex, const TCWT_CONTEXT_X64& before, const TCWT_CONTEXT_X64& after, const TCWT_BLOB_REF& stackBefore, const TCWT_BLOB_REF& stackAfter, const std::string& event) {
    TCWT_BETWEEN_SYSCALL_TRACE_STEP r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.rip_before = before.rip;
    r.rip_after = after.rip;
    if (auto* m = find_module_for_address(s, after.rip)) {
        r.module_id = m->info.id;
        r.module_base = m->info.base;
        r.module_offset = after.rip - m->info.base;
        r.module_path_sid = s.writer.sid(narrow(m->info.path));
    }
    r.stack_before_blob_id = stackBefore.blob_id;
    r.stack_after_blob_id = stackAfter.blob_id;
    r.event_sid = s.writer.sid(event);
    r.context_before = before;
    r.context_after = after;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_TRACE_STEP, p);
}

static void write_between_syscall_trace_end(TraceState& s, DWORD tid, const CONTEXT& c, uint64_t siteId, uint64_t siteAddress, uint32_t syscallNumber, const std::string& syscallName, const TCWT_BLOB_REF& stack, const std::string& reason) {
    TCWT_BETWEEN_SYSCALL_TRACE_END r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.step_count = s.betweenTraceStep;
    r.from_call_id = s.betweenTraceFromCallId;
    r.to_syscall_site_id = siteId;
    r.to_syscall_address = siteAddress;
    r.pid = s.pid;
    r.tid = tid;
    r.to_syscall_number = syscallNumber;
    r.to_syscall_name_sid = s.writer.sid(syscallName);
    r.qpc_timestamp = qpc_now();
    r.filetime_utc = filetime_now();
    r.final_stack_blob_id = stack.blob_id;
    r.reason_sid = s.writer.sid(reason);
    r.context = context_from_win(c);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_TRACE_END, p);
}

static void write_thread(TraceState& s, uint16_t type, DWORD tid) {
    std::vector<uint8_t> p;
    uint64_t seq = s.threads[tid].seq;
    append_pod(p, tid);
    append_pod(p, seq);
    append_pod(p, filetime_now());
    s.writer.write_record(type, p);
    write_thread_timeline(s, tid, 0, type == TCWT_REC_THREAD_START ? "thread-start" : "thread-end");
}

static void write_module(TraceState& s, uint16_t type, const ModuleInfo& m) {
    if (type == TCWT_REC_MODULE_LOAD && m.base) {
        auto it = s.modulesByBase.find(m.base);
        if (it != s.modulesByBase.end()) {
            auto lm = s.liveModules.find(m.base);
            if (lm != s.liveModules.end()) {
                if (m.size && !lm->second.info.size) lm->second.info.size = m.size;
                if (!m.path.empty() && lm->second.info.path.empty()) lm->second.info.path = m.path;
                lm->second.info.isNtdll = lm->second.info.isNtdll || m.isNtdll;
                lm->second.info.isWin32u = lm->second.info.isWin32u || m.isWin32u;
            }
            return;
        }
        s.modulesByBase[m.base] = m.id;
        LiveModule lm{};
        lm.info = m;
        lm.loadSeq = ++s.moduleEventSeq;
        lm.loaded = true;
        s.liveModules[m.base] = lm;
    } else if (type == TCWT_REC_MODULE_UNLOAD && m.base) {
        auto it = s.liveModules.find(m.base);
        if (it != s.liveModules.end()) {
            it->second.loaded = false;
            it->second.unloadSeq = ++s.moduleEventSeq;
        }
    }
    std::vector<uint8_t> p;
    append_pod(p, m.id);
    append_pod(p, m.base);
    append_pod(p, m.size);
    uint32_t flags = (m.isNtdll ? 1u : 0u) | (m.isWin32u ? 2u : 0u);
    // Module paths and bytes are preserved raw in this secure-context format. The
    // legacy --hash-modules switch is accepted but no longer changes output.
    append_pod(p, flags);
    append_pod(p, s.writer.sid(narrow(m.path)));
    s.writer.write_record(type, p);
    write_transition_event(s, 0, 0, m.base, 0, type == TCWT_REC_MODULE_LOAD ? "module-load" : "module-unload", narrow(m.path));
}

static void write_module_snapshot(TraceState& s, uint64_t callId, DWORD tid, const std::string& reason) {
    TCWT_MODULE_SNAPSHOT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.reason_sid = s.writer.sid(reason);
    for (const auto& [_, lm] : s.liveModules) if (lm.loaded) ++r.module_count;
    std::vector<uint8_t> p;
    append_pod(p, r);
    for (const auto& [_, lm] : s.liveModules) {
        if (!lm.loaded) continue;
        TCWT_MODULE_SNAPSHOT_ENTRY e{};
        e.module_id = lm.info.id;
        e.base = lm.info.base;
        e.size = lm.info.size;
        e.load_sequence = lm.loadSeq;
        e.unload_sequence = lm.unloadSeq;
        e.path_sid = s.writer.sid(narrow(lm.info.path));
        e.flags = (lm.info.isNtdll ? 1u : 0u) | (lm.info.isWin32u ? 2u : 0u);
        append_pod(p, e);
    }
    s.writer.write_record(TCWT_REC_MODULE_SNAPSHOT, p);
}

static void write_syscall_module_context(TraceState& s, const ThreadState& t, uint64_t callId, DWORD tid) {
    TCWT_SYSCALL_MODULE_CONTEXT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.entry_rip = t.entry.before.rip;
    r.return_rip = t.entry.returnAddress;
    if (auto* m = find_module_for_address(s, r.entry_rip)) {
        r.entry_module_id = m->info.id;
        r.entry_module_base = m->info.base;
        r.entry_module_offset = r.entry_rip - m->info.base;
        r.entry_module_path_sid = s.writer.sid(narrow(m->info.path));
    }
    if (auto* m = find_module_for_address(s, r.return_rip)) {
        r.return_module_id = m->info.id;
        r.return_module_base = m->info.base;
        r.return_module_offset = r.return_rip - m->info.base;
        r.return_module_path_sid = s.writer.sid(narrow(m->info.path));
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_SYSCALL_MODULE_CONTEXT, p);
}

static void write_breakpoint_state(TraceState& s, uint64_t siteId, uint64_t address, const std::string& action, uint32_t status) {
    TCWT_BREAKPOINT_STATE b{};
    b.version = 1;
    b.header_size = sizeof(b);
    b.site_id = siteId;
    b.address = address;
    b.action_sid = s.writer.sid(action);
    b.status = status;
    std::vector<uint8_t> p;
    append_pod(p, b);
    s.writer.write_record(TCWT_REC_BREAKPOINT_STATE, p);
}

static void write_path_observed(TraceState& s, uint64_t callId, DWORD tid, const std::wstring& ntPath, const std::string& rootPath, const std::string& semantic, const std::string& source) {
    if (ntPath.empty() && rootPath.empty()) return;
    TCWT_PATH_OBSERVED r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.path_id = ++s.pathId;
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.nt_path_sid = s.writer.sid(narrow(ntPath));
    r.dos_path_sid = 0;
    r.root_path_sid = s.writer.sid(rootPath);
    r.semantic_sid = s.writer.sid(semantic);
    r.source_sid = s.writer.sid(source);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_PATH_OBSERVED, p);

    std::string ntRaw = narrow(ntPath);
    std::string nt = ntRaw;
    std::string dos;
    std::string device;
    std::string normalized;
    if (nt.rfind("\\??\\", 0) == 0) {
        dos = ntRaw.substr(4);
        normalized = dos;
    } else if (ntRaw.rfind("\\Device\\", 0) == 0) {
        device = ntRaw;
        normalized = ntRaw;
    } else {
        normalized = ntRaw.empty() ? rootPath : ntRaw;
    }
    TCWT_PATH_TRANSLATION tr{};
    tr.version = 1;
    tr.header_size = sizeof(tr);
    tr.path_id = r.path_id;
    tr.call_id = callId;
    tr.pid = s.pid;
    tr.tid = tid;
    tr.nt_path_sid = s.writer.sid(nt);
    tr.dos_path_sid = s.writer.sid(dos);
    tr.device_path_sid = s.writer.sid(device);
    tr.normalized_replay_path_sid = s.writer.sid(normalized);
    tr.source_sid = s.writer.sid(source);
    std::vector<uint8_t> tp;
    append_pod(tp, tr);
    s.writer.write_record(TCWT_REC_PATH_TRANSLATION, tp);
}

static void write_object_observed(TraceState& s, uint64_t objectId, uint64_t callId, DWORD tid, uint64_t handleValue, const std::string& typeName, const std::string& kernelName, const std::string& semantic, const std::string& source, uint32_t grantedAccess, uint32_t attributes) {
    TCWT_OBJECT_OBSERVED o{};
    o.version = 1;
    o.header_size = sizeof(o);
    o.object_id = objectId;
    o.call_id = callId;
    o.pid = s.pid;
    o.tid = tid;
    o.handle_value = handleValue;
    o.object_type_sid = s.writer.sid(typeName.empty() ? "Unknown" : typeName);
    o.kernel_name_sid = s.writer.sid(kernelName);
    o.semantic_sid = s.writer.sid(semantic.empty() ? "unknown" : semantic);
    o.source_sid = s.writer.sid(source);
    o.granted_access = grantedAccess;
    o.attributes = attributes;
    std::vector<uint8_t> p;
    append_pod(p, o);
    s.writer.write_record(TCWT_REC_OBJECT_OBSERVED, p);
}

static void write_object_instance(TraceState& s, uint64_t objectId, DWORD tid, uint64_t boundaryIndex, uint64_t handleValue, const std::string& objectKind, const std::string& source, uint64_t creatorRip, uint64_t creatorCallStackId, uint64_t backingHeapBase = 0, uint64_t initialBlobId = 0, uint64_t guestAddress = 0, uint64_t parentObjectId = 0) {
    TCWT_OBJECT_INSTANCE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.object_id = objectId;
    r.first_boundary_index = boundaryIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.object_kind_sid = s.writer.sid(objectKind.empty() ? "unknown" : objectKind);
    r.source_sid = s.writer.sid(source);
    r.guest_address = guestAddress;
    r.creator_rip = creatorRip;
    uint64_t base = 0;
    fill_module_fields(s, creatorRip, r.creator_module_id, base, r.creator_module_offset);
    r.creator_call_stack_id = creatorCallStackId;
    r.related_handle = handleValue;
    r.parent_object_id = parentObjectId;
    r.backing_heap_base = backingHeapBase;
    r.initial_blob_id = initialBlobId;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_OBJECT_INSTANCE, p);
    write_recognized_structure(s, tid, boundaryIndex, "handle-backed-object", guestAddress ? guestAddress : handleValue, objectId, backingHeapBase);
    write_decision_hotspot(s, tid, boundaryIndex, "object-instance", creatorRip, "handle-backed object observed", backingHeapBase, objectId);
}

static void write_handle_event(TraceState& s, DWORD tid, uint64_t boundaryIndex, uint64_t stepIndex, uint64_t handleValue, const std::string& eventKind, uint64_t objectId, uint64_t rip) {
    TCWT_HANDLE_EVENT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.boundary_index = boundaryIndex;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.handle_value = handleValue;
    r.event_kind_sid = s.writer.sid(eventKind);
    r.object_id = objectId;
    r.rip = rip;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_HANDLE_EVENT, p);
}

static void write_handle_state_rows(TraceState& s, DWORD tid, uint64_t boundaryIndex) {
    if (!s.opt.captureHandles) return;
    for (const auto& [handleValue, info] : s.handleState) {
        TCWT_HANDLE_STATE r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.boundary_index = boundaryIndex;
        r.pid = s.pid;
        r.tid = tid;
        r.handle_value = handleValue;
        r.object_id = info.object_id;
        r.object_kind_sid = s.writer.sid(info.object_kind.empty() ? "unknown" : info.object_kind);
        r.granted_access = info.granted_access;
        r.handle_attributes = info.attributes;
        r.creator_syscall_index = info.creator_syscall_index;
        r.creator_rip = info.creator_rip;
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_HANDLE_STATE, p);
    }
}

static void write_semantic_gap(TraceState& s, uint64_t callId, uint32_t syscallNumber, const std::string& syscallName, const std::string& reason, const std::string& requiredModel) {
    TCWT_SEMANTIC_GAP g{};
    g.version = 1;
    g.header_size = sizeof(g);
    g.call_id = callId;
    g.syscall_number = syscallNumber;
    g.syscall_name_sid = s.writer.sid(syscallName);
    g.reason_sid = s.writer.sid(reason);
    g.required_model_sid = s.writer.sid(requiredModel);
    std::vector<uint8_t> p;
    append_pod(p, g);
    s.writer.write_record(TCWT_REC_SEMANTIC_GAP, p);

    TCWT_MODEL_REQUIRED mr{};
    mr.version = 1;
    mr.header_size = sizeof(mr);
    mr.call_id = callId;
    mr.syscall_number = syscallNumber;
    mr.syscall_name_sid = s.writer.sid(syscallName);
    mr.subsystem_sid = s.writer.sid(subsystem_from_syscall(syscallName));
    mr.required_model_sid = s.writer.sid(requiredModel);
    mr.reason_sid = s.writer.sid(reason);
    mr.readiness_sid = s.writer.sid("missing-model");
    std::vector<uint8_t> mp;
    append_pod(mp, mr);
    s.writer.write_record(TCWT_REC_MODEL_REQUIRED, mp);
}

static void update_readiness(TraceState& s, const std::string& syscallName, uint16_t ns, bool gap) {
    auto& r = s.readiness[subsystem_from_syscall(syscallName, ns)];
    ++r.total;
    if (gap) ++r.gaps;
    else ++r.supported;
}

static void write_replay_syscall_result(TraceState& s, const ThreadState& t, uint64_t callId, uint64_t status) {
    TCWT_REPLAY_SYSCALL_RESULT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = GetThreadId(t.handle);
    r.syscall_number = t.syscallNumber;
    r.syscall_name_sid = s.writer.sid(t.syscallName);
    r.semantic_sid = s.writer.sid(semantic_from_type_or_syscall("", t.syscallName));
    r.canonical_status_sid = s.writer.sid(canonical_status(status));
    r.raw_return = status;
    r.replay_return = status;
    for (const auto& ca : t.entry.captures) {
        if (ca.rec.value_kind == TCWT_VAL_BUFFER && ca.rec.pointee_after.blob_id) {
            r.output_blob_id = ca.rec.pointee_after.blob_id;
            break;
        }
    }
    if (!r.output_blob_id) for (const auto& ca : t.entry.captures) {
        if (ca.rec.direction == TCWT_ARG_OUT || ca.rec.direction == TCWT_ARG_INOUT) {
            if (ca.rec.pointee_after.blob_id) {
                r.output_blob_id = ca.rec.pointee_after.blob_id;
                break;
            }
        }
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_REPLAY_SYSCALL_RESULT, p);
}

static void write_replay_handle_map(TraceState& s, uint64_t callId, DWORD tid, uint64_t handleValue, uint64_t objectId, const std::string& typeName, const std::string& semantic) {
    TCWT_REPLAY_HANDLE_MAP r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.handle_value = handleValue;
    r.object_id = objectId;
    r.object_type_sid = s.writer.sid(typeName.empty() ? "Unknown" : typeName);
    r.semantic_sid = s.writer.sid(semantic.empty() ? "unknown" : semantic);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_REPLAY_HANDLE_MAP, p);
}

static void write_handle_table_snapshot(TraceState& s, uint64_t callId, DWORD tid, const std::string& reason) {
    TCWT_HANDLE_TABLE_SNAPSHOT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.handle_count = static_cast<uint32_t>(s.handleObjects.size());
    r.reason_sid = s.writer.sid(reason);
    std::vector<uint8_t> p;
    append_pod(p, r);
    for (const auto& [handle, objectId] : s.handleObjects) {
        TCWT_HANDLE_TABLE_ENTRY e{};
        e.handle_value = handle;
        e.object_id = objectId;
        std::string type = s.handleTypes[handle];
        std::string semantic = semantic_from_type_or_syscall(type, "");
        e.object_type_sid = s.writer.sid(type.empty() ? "Unknown" : type);
        e.semantic_sid = s.writer.sid(semantic.empty() ? "unknown" : semantic);
        append_pod(p, e);
    }
    s.writer.write_record(TCWT_REC_HANDLE_TABLE_SNAPSHOT, p);
}

static void write_memory_write_record(TraceState& s, uint64_t callId, DWORD tid, uint64_t dest, uint64_t size, uint64_t beforeBlob, uint64_t afterBlob, const std::string& source, const std::string& kind, uint32_t oldProtect = 0, uint32_t newProtect = 0) {
    if (!afterBlob && !beforeBlob) return;
    TCWT_MEMORY_WRITE r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.destination_address = dest;
    r.size = size;
    r.before_blob_id = beforeBlob;
    r.after_blob_id = afterBlob;
    r.source_sid = s.writer.sid(source);
    r.kind_sid = s.writer.sid(kind);
    r.old_protect = oldProtect;
    r.new_protect = newProtect;
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_MEMORY_WRITE, p);
}

static void write_process_state_snapshot(TraceState& s, uint64_t callId, DWORD tid, const std::string& reason) {
    TCWT_PROCESS_STATE_SNAPSHOT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = tid;
    r.reason_sid = s.writer.sid(reason);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qpi = reinterpret_cast<NtQueryInformationProcessFn>(ntdll ? GetProcAddress(ntdll, "NtQueryInformationProcess") : nullptr);
    auto qti = reinterpret_cast<NtQueryInformationThreadFn>(ntdll ? GetProcAddress(ntdll, "NtQueryInformationThread") : nullptr);
    if (qpi) {
        ProcessBasicInfoLocal pbi{};
        ULONG ret = 0;
        LONG st = qpi(s.process, 0, &pbi, sizeof(pbi), &ret);
        if (st >= 0) r.peb_address = pbi.PebBaseAddress;
        else r.status = static_cast<uint32_t>(st);
    }
    auto it = s.threads.find(tid);
    if (qti && it != s.threads.end() && it->second.handle) {
        ThreadBasicInfoLocal tbi{};
        ULONG ret = 0;
        LONG st = qti(it->second.handle, 0, &tbi, sizeof(tbi), &ret);
        if (st >= 0) r.teb_address = tbi.TebBaseAddress;
        else if (!r.status) r.status = static_cast<uint32_t>(st);
    }
    MemoryReader mr(s.process);
    if (r.peb_address) {
        auto b = mr.read(r.peb_address, 0x400, 0x400);
        auto ref = s.writer.write_blob_ex(r.peb_address, b.requested, b.status, b.bytes, "process-state-peb", reason);
        r.peb_blob_id = ref.blob_id;
        uint64_t pp = 0;
        mr.read_exact(r.peb_address + 0x20, &pp, sizeof(pp));
        r.process_parameters = pp;
    }
    if (r.teb_address) {
        auto b = mr.read(r.teb_address, 0x400, 0x400);
        auto ref = s.writer.write_blob_ex(r.teb_address, b.requested, b.status, b.bytes, "process-state-teb", reason);
        r.teb_blob_id = ref.blob_id;
        mr.read_exact(r.teb_address + 0x08, &r.stack_base, sizeof(r.stack_base));
        mr.read_exact(r.teb_address + 0x10, &r.stack_limit, sizeof(r.stack_limit));
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_PROCESS_STATE_SNAPSHOT, p);
}

static void write_between_live_context(TraceState& s, DWORD tid, uint64_t stepIndex, const std::string& stage, uint64_t stackBlobId) {
    TCWT_BETWEEN_SYSCALL_LIVE_CONTEXT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.trace_id = s.betweenTraceId;
    r.boundary_index = s.betweenTraceBoundary;
    r.step_index = stepIndex;
    r.pid = s.pid;
    r.tid = tid;
    r.stage_sid = s.writer.sid(stage);
    r.stack_blob_id = stackBlobId;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qpi = reinterpret_cast<NtQueryInformationProcessFn>(ntdll ? GetProcAddress(ntdll, "NtQueryInformationProcess") : nullptr);
    auto qti = reinterpret_cast<NtQueryInformationThreadFn>(ntdll ? GetProcAddress(ntdll, "NtQueryInformationThread") : nullptr);
    if (qpi) {
        ProcessBasicInfoLocal pbi{};
        ULONG ret = 0;
        if (qpi(s.process, 0, &pbi, sizeof(pbi), &ret) >= 0) r.peb_address = pbi.PebBaseAddress;
    }
    auto it = s.threads.find(tid);
    if (qti && it != s.threads.end() && it->second.handle) {
        ThreadBasicInfoLocal tbi{};
        ULONG ret = 0;
        if (qti(it->second.handle, 0, &tbi, sizeof(tbi), &ret) >= 0) r.teb_address = tbi.TebBaseAddress;
    }
    MemoryReader mr(s.process);
    auto capture = [&](uint64_t address, uint64_t size, const std::string& reason) -> uint64_t {
        if (!address || !size) return 0;
        auto b = mr.read(address, size, size);
        return s.writer.write_blob_ex(address, b.requested, b.status, b.bytes, reason, stage).blob_id;
    };
    if (r.peb_address) {
        write_recognized_structure(s, tid, s.betweenTraceBoundary, "PEB", r.peb_address);
        r.peb_blob_id = capture(r.peb_address, 0x1000, "between-live-peb");
        mr.read_exact(r.peb_address + 0x18, &r.ldr, sizeof(r.ldr));
        mr.read_exact(r.peb_address + 0x20, &r.process_parameters, sizeof(r.process_parameters));
        mr.read_exact(r.peb_address + 0x30, &r.process_heap, sizeof(r.process_heap));
        write_recognized_structure(s, tid, s.betweenTraceBoundary, "PEB_LDR_DATA", r.ldr);
        write_recognized_structure(s, tid, s.betweenTraceBoundary, "RTL_USER_PROCESS_PARAMETERS", r.process_parameters);
        write_recognized_structure(s, tid, s.betweenTraceBoundary, "ProcessHeap", r.process_heap, 0, r.process_heap);
        r.ldr_blob_id = capture(r.ldr, 0x1000, "between-live-peb-ldr");
        r.process_parameters_blob_id = capture(r.process_parameters, 0x1000, "between-live-process-parameters");
        r.process_heap_blob_id = capture(r.process_heap, 0x1000, "between-live-process-heap");
    }
    if (r.teb_address) {
        write_recognized_structure(s, tid, s.betweenTraceBoundary, "TEB", r.teb_address);
        r.teb_blob_id = capture(r.teb_address, 0x1000, "between-live-teb");
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_BETWEEN_SYSCALL_LIVE_CONTEXT, p);
}

static bool read_u64_ptr(const TraceState& s, uint64_t ptr, uint64_t& out) {
    out = 0;
    if (!ptr) return false;
    MemoryReader mr(s.process);
    return mr.read_exact(ptr, &out, sizeof(out));
}

static uint64_t arg_blob_id(const EntryCapture& e, size_t index, bool after) {
    if (index >= e.captures.size()) return 0;
    return after ? e.captures[index].rec.pointee_after.blob_id : e.captures[index].rec.pointee_before.blob_id;
}

static void write_replay_memory_effect(TraceState& s, const ThreadState& t, uint64_t callId, uint64_t status) {
    const auto& name = t.syscallName;
    if (name != "NtAllocateVirtualMemory" && name != "NtFreeVirtualMemory" && name != "NtProtectVirtualMemory" &&
        name != "NtMapViewOfSection" && name != "NtUnmapViewOfSection") return;
    TCWT_REPLAY_MEMORY_EFFECT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = GetThreadId(t.handle);
    r.syscall_name_sid = s.writer.sid(name);
    r.effect_sid = s.writer.sid(name == "NtAllocateVirtualMemory" ? "allocate" :
                                name == "NtFreeVirtualMemory" ? "free" :
                                name == "NtProtectVirtualMemory" ? "protect" :
                                name == "NtMapViewOfSection" ? "map-view" : "unmap-view");
    r.status = status;
    if (name == "NtAllocateVirtualMemory" || name == "NtFreeVirtualMemory" || name == "NtProtectVirtualMemory") {
        read_u64_ptr(s, t.entry.args[1], r.base_address);
        read_u64_ptr(s, t.entry.args[2], r.size);
        if (name == "NtProtectVirtualMemory") {
            r.new_protect = static_cast<uint32_t>(t.entry.args[3]);
            uint64_t oldp = 0;
            read_u64_ptr(s, t.entry.args[4], oldp);
            r.old_protect = static_cast<uint32_t>(oldp);
        }
    } else if (name == "NtMapViewOfSection") {
        read_u64_ptr(s, t.entry.args[2], r.base_address);
        read_u64_ptr(s, t.entry.args[6], r.size);
        r.new_protect = static_cast<uint32_t>(t.entry.args[9]);
    } else if (name == "NtUnmapViewOfSection") {
        r.base_address = t.entry.args[1];
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_REPLAY_MEMORY_EFFECT, p);
}

static void write_replay_file_effect(TraceState& s, const ThreadState& t, uint64_t callId, uint64_t status) {
    const auto& name = t.syscallName;
    if (name != "NtCreateFile" && name != "NtOpenFile" && name != "NtReadFile" && name != "NtWriteFile" &&
        name != "NtQueryInformationFile" && name != "NtSetInformationFile") return;
    TCWT_REPLAY_FILE_EFFECT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = GetThreadId(t.handle);
    r.syscall_name_sid = s.writer.sid(name);
    r.effect_sid = s.writer.sid(name == "NtReadFile" ? "read" :
                                name == "NtWriteFile" ? "write" :
                                name == "NtQueryInformationFile" ? "query-info" :
                                name == "NtSetInformationFile" ? "set-info" :
                                name == "NtOpenFile" ? "open" : "create");
    r.status = status;
    if (name == "NtCreateFile" || name == "NtOpenFile") {
        uint64_t hv = 0;
        read_u64_ptr(s, t.entry.args[0], hv);
        r.handle_value = hv;
        r.object_id = s.handleObjects[hv];
    } else {
        r.handle_value = t.entry.args[0];
        r.object_id = s.handleObjects[r.handle_value];
        if (name == "NtReadFile" || name == "NtWriteFile") {
            r.size = t.entry.args[6] & 0xffffffffull;
            r.blob_id = arg_blob_id(t.entry, 5, name == "NtReadFile");
            int64_t off = 0;
            MemoryReader mr(s.process);
            if (t.entry.args[7] && mr.read_exact(t.entry.args[7], &off, sizeof(off))) r.offset = static_cast<uint64_t>(off);
        } else {
            r.size = t.entry.args[3];
            r.blob_id = arg_blob_id(t.entry, 2, name == "NtQueryInformationFile");
        }
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_REPLAY_FILE_EFFECT, p);
}

static void write_replay_registry_effect(TraceState& s, const ThreadState& t, uint64_t callId, uint64_t status) {
    const auto& name = t.syscallName;
    if (name != "NtOpenKey" && name != "NtCreateKey" && name != "NtQueryValueKey" && name != "NtSetValueKey") return;
    TCWT_REPLAY_REGISTRY_EFFECT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = GetThreadId(t.handle);
    r.syscall_name_sid = s.writer.sid(name);
    r.effect_sid = s.writer.sid(name == "NtQueryValueKey" ? "query-value" :
                                name == "NtSetValueKey" ? "set-value" :
                                name == "NtCreateKey" ? "create-key" : "open-key");
    r.status = status;
    if (name == "NtOpenKey" || name == "NtCreateKey") {
        read_u64_ptr(s, t.entry.args[0], r.handle_value);
        r.object_id = s.handleObjects[r.handle_value];
    } else {
        r.handle_value = t.entry.args[0];
        r.object_id = s.handleObjects[r.handle_value];
        std::wstring valueName = read_remote_unicode(s.process, MemoryReader(s.process), t.entry.args[1]);
        r.value_name_sid = s.writer.sid(narrow(valueName));
        r.data_blob_id = arg_blob_id(t.entry, name == "NtSetValueKey" ? 4 : 3, name == "NtQueryValueKey");
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_REPLAY_REGISTRY_EFFECT, p);
}

static void write_replay_wait_effect(TraceState& s, const ThreadState& t, uint64_t callId, uint64_t status) {
    const auto& name = t.syscallName;
    if (name != "NtWaitForSingleObject" && name != "NtWaitForMultipleObjects" && name != "NtDelayExecution") return;
    TCWT_REPLAY_WAIT_EFFECT r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.call_id = callId;
    r.pid = s.pid;
    r.tid = GetThreadId(t.handle);
    r.syscall_name_sid = s.writer.sid(name);
    r.effect_sid = s.writer.sid(status == 0 ? "satisfied" : "wait-status");
    r.status = status;
    if (name == "NtWaitForSingleObject") {
        r.handle_value = t.entry.args[0];
        r.object_id = s.handleObjects[r.handle_value];
        r.timeout_ptr = t.entry.args[2];
    } else if (name == "NtWaitForMultipleObjects") {
        r.timeout_ptr = t.entry.args[4];
    } else {
        r.timeout_ptr = t.entry.args[1];
    }
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_REPLAY_WAIT_EFFECT, p);
}

static void write_replay_effects(TraceState& s, const ThreadState& t, uint64_t callId, uint64_t status) {
    write_replay_memory_effect(s, t, callId, status);
    write_replay_file_effect(s, t, callId, status);
    write_replay_registry_effect(s, t, callId, status);
    write_replay_wait_effect(s, t, callId, status);
}

static void write_readiness_summary(TraceState& s) {
    for (const auto& [subsystem, counts] : s.readiness) {
        TCWT_REPLAY_READINESS r{};
        r.version = 1;
        r.header_size = sizeof(r);
        r.subsystem_sid = s.writer.sid(subsystem);
        r.readiness_sid = s.writer.sid(counts.gaps ? "partial" : "ready");
        r.supported_count = counts.supported;
        r.gap_count = counts.gaps;
        r.syscall_count = counts.total;
        std::vector<uint8_t> p;
        append_pod(p, r);
        s.writer.write_record(TCWT_REC_REPLAY_READINESS, p);
    }
}

static void write_object_relation(TraceState& s, uint64_t callId, DWORD tid, uint64_t subjectObject, uint64_t objectObject, uint64_t subjectHandle, uint64_t objectHandle, const std::string& relation, const std::string& source) {
    TCWT_OBJECT_RELATION r{};
    r.version = 1;
    r.header_size = sizeof(r);
    r.relation_id = ++s.relationId;
    r.call_id = callId;
    r.subject_object_id = subjectObject;
    r.object_object_id = objectObject;
    r.subject_handle_value = subjectHandle;
    r.object_handle_value = objectHandle;
    r.pid = s.pid;
    r.tid = tid;
    r.relation_type_sid = s.writer.sid(relation);
    r.source_sid = s.writer.sid(source);
    std::vector<uint8_t> p;
    append_pod(p, r);
    s.writer.write_record(TCWT_REC_OBJECT_RELATION, p);
}

static void write_access_decision(TraceState& s, uint64_t callId, DWORD tid, const std::string& syscallName, const std::string& semantic, uint64_t handleValue, uint64_t objectId, uint32_t desiredAccess, uint32_t grantedAccess, uint32_t shareAccess, uint32_t disposition, uint32_t createOptions, uint32_t attributes, uint64_t status) {
    TCWT_ACCESS_DECISION a{};
    a.version = 1;
    a.header_size = sizeof(a);
    a.call_id = callId;
    a.pid = s.pid;
    a.tid = tid;
    a.syscall_name_sid = s.writer.sid(syscallName);
    a.semantic_sid = s.writer.sid(semantic);
    a.handle_value = handleValue;
    a.object_id = objectId;
    a.desired_access = desiredAccess;
    a.granted_access = grantedAccess;
    a.share_access = shareAccess;
    a.create_disposition = disposition;
    a.create_options = createOptions;
    a.attributes = attributes;
    a.status = status;
    std::vector<uint8_t> p;
    append_pod(p, a);
    s.writer.write_record(TCWT_REC_ACCESS_DECISION, p);
}

static void observe_object_attributes(TraceState& s, uint64_t callId, DWORD tid, const EntryCapture& entry, size_t argIndex, const std::string& syscallName, const std::string& semantic) {
    if (argIndex >= std::size(entry.args)) return;
    uint64_t oaAddr = entry.args[argIndex];
    if (!oaAddr) return;
    MemoryReader mr(s.process);
    RemoteObjectAttributes oa{};
    if (!mr.read_exact(oaAddr, &oa, sizeof(oa))) return;
    std::wstring objectName = read_remote_unicode(s.process, mr, oa.ObjectName);
    std::string rootName;
    if (oa.RootDirectory) {
        rootName = query_child_handle_name(s.process, oa.RootDirectory);
        write_object_relation(s, callId, tid, 0, s.handleObjects[oa.RootDirectory], 0, oa.RootDirectory, "root-directory-context", syscallName + ".ObjectAttributes");
    }
    write_path_observed(s, callId, tid, objectName, rootName, semantic, syscallName + ".ObjectAttributes");
}

static void snapshot_memory_regions(TraceState& s, const char* reason) {
    uint8_t* p = nullptr;
    MEMORY_BASIC_INFORMATION mbi{};
    MemoryReader mr(s.process);
    uint64_t count = 0;
    while (VirtualQueryEx(s.process, p, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        auto base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        if (mbi.State == MEM_COMMIT && readable_protect(mbi.Protect) && mbi.RegionSize) {
            MemoryRead r = mr.read(base, mbi.RegionSize, s.opt.maxBlobBytes);
            TCWT_BLOB_REF ref = s.writer.write_blob(base, r.requested, r.status, r.bytes);
            (void)ref;
            ++count;
        }
        p = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (reinterpret_cast<uint64_t>(p) <= base) break;
    }
    s.writer.write_text_record(TCWT_REC_WARNING, std::string("memory snapshot ") + reason + " regions=" + std::to_string(count));
}

static HANDLE open_std_file(const std::wstring& path, DWORD access, DWORD creation) {
    if (path.empty()) return nullptr;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    return CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, creation, FILE_ATTRIBUTE_NORMAL, nullptr);
}

static std::vector<wchar_t> build_env_block(const std::vector<std::wstring>& overrides) {
    if (overrides.empty()) return {};
    std::vector<std::wstring> vars;
    LPWCH env = GetEnvironmentStringsW();
    if (env) {
        for (LPWCH p = env; *p; p += wcslen(p) + 1) vars.emplace_back(p);
        FreeEnvironmentStringsW(env);
    }
    for (const auto& ov : overrides) {
        size_t eq = ov.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = lower_w(ov.substr(0, eq + 1));
        vars.erase(std::remove_if(vars.begin(), vars.end(), [&](const std::wstring& v) { return lower_w(v).rfind(key, 0) == 0; }), vars.end());
        vars.push_back(ov);
    }
    std::sort(vars.begin(), vars.end());
    std::vector<wchar_t> block;
    for (const auto& v : vars) {
        block.insert(block.end(), v.begin(), v.end());
        block.push_back(0);
    }
    block.push_back(0);
    return block;
}

static void register_site(TraceState& s, SyscallSiteInfo& site) {
    if (site.rec.address == 0 || s.sitesByAddress.count(site.rec.address)) return;
    if (!site.name.empty()) {
        site.rec.name_sid = s.writer.sid(site.name);
        s.protos.bind_number(site.rec.syscall_number, site.name);
    }
    s.sitesByAddress[site.rec.address] = site;
    std::vector<uint8_t> p;
    append_pod(p, site.rec);
    s.writer.write_record(TCWT_REC_SYSCALL_SITE, p);
    std::string err;
    if (!s.bps.install(s.process, site.rec.address, site.rec.site_id, &err)) {
        s.writer.write_text_record(TCWT_REC_WARNING, err);
        write_breakpoint_state(s, site.rec.site_id, site.rec.address, "install", GetLastError());
    } else {
        write_breakpoint_state(s, site.rec.site_id, site.rec.address, "install", 0);
    }
}

static void discover_and_patch(TraceState& s, const ModuleInfo& m) {
    bool namedWant = (m.isNtdll && has_token(s.opt.captureSites, L"ntdll")) || (m.isWin32u && has_token(s.opt.captureSites, L"win32u"));
    bool probeUnknownModule = !m.isNtdll && !m.isWin32u && (has_token(s.opt.captureSites, L"ntdll") || has_token(s.opt.captureSites, L"win32u"));
    bool want = namedWant || probeUnknownModule;
    if (!want) return;
    auto sites = discover_exported_syscall_sites(s.process, m);
    for (auto& site : sites) {
        register_site(s, site);
    }
}

static void discover_direct_once(TraceState& s) {
    if (s.directScanDone || !has_token(s.opt.captureSites, L"direct")) return;
    s.directScanDone = true;
    auto sites = discover_direct_syscall_sites(s.process, ++s.nextModuleId);
    for (auto& site : sites) {
        register_site(s, site);
    }
}

static bool is_exec_protect_local(uint32_t p) {
    p &= 0xffu;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

static void rescan_direct_region_after_protect(TraceState& s, const ThreadState& t) {
    if (!has_token(s.opt.captureSites, L"direct") || t.syscallName != "NtProtectVirtualMemory") return;
    uint64_t basePtr = t.entry.args[1];
    uint64_t sizePtr = t.entry.args[2];
    uint32_t newProtect = static_cast<uint32_t>(t.entry.args[3]);
    if (!is_exec_protect_local(newProtect) || !basePtr || !sizePtr) return;
    MemoryReader mr(s.process);
    uint64_t base = 0, size = 0;
    if (!mr.read_exact(basePtr, &base, sizeof(base)) || !mr.read_exact(sizePtr, &size, sizeof(size)) || !base || !size) return;
    auto sites = discover_direct_syscall_sites(s.process, ++s.nextModuleId);
    uint64_t end = base + size;
    for (auto& site : sites) {
        if (site.rec.address >= base && site.rec.address < end) register_site(s, site);
    }
}

static void enumerate_modules_and_discover(TraceState& s) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, s.pid);
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            std::wstring name = lower_w(me.szModule);
            if (name != L"ntdll.dll" && name != L"win32u.dll") continue;
            ModuleInfo m{};
            m.id = ++s.nextModuleId;
            m.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
            m.size = me.modBaseSize;
            m.path = me.szExePath;
            m.isNtdll = name == L"ntdll.dll";
            m.isWin32u = name == L"win32u.dll";
            write_module(s, TCWT_REC_MODULE_LOAD, m);
            discover_and_patch(s, m);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    discover_direct_once(s);
}

static void write_handle_records(TraceState& s, const SyscallPrototype* proto, const ThreadState& t, const CONTEXT& after, const EntryCapture& entry, uint64_t callId) {
    if (!s.opt.captureHandles || !proto) return;
    if (after.Rax != 0) return;
    auto observe = [&](size_t argIndex, const char* type) -> uint64_t {
        if (argIndex >= entry.captures.size()) return 0;
        uint64_t ptr = entry.captures[argIndex].rec.raw_value_before;
        uint64_t hv = 0;
        MemoryReader mr(s.process);
        if (!ptr || !mr.read_exact(ptr, &hv, sizeof(hv)) || !hv) return 0;
        std::string queriedType = query_child_handle_type(s.process, hv);
        std::string queriedName = query_child_handle_name(s.process, hv);
        std::string finalType = queriedType.empty() ? type : queriedType;
        std::string semantic = semantic_from_type_or_syscall(finalType, proto->name);
        uint32_t desired = entry.args[1] <= UINT32_MAX ? static_cast<uint32_t>(entry.args[1]) : 0;
        uint32_t attrs = 0;
        if (proto->name == "NtCreateFile" || proto->name == "NtOpenFile" || proto->name == "NtCreateSection" ||
            proto->name == "NtCreateKey" || proto->name == "NtOpenKey" || proto->name == "NtCreateEvent" ||
            proto->name == "NtOpenEvent" || proto->name == "NtCreateThreadEx") {
            uint64_t oaPtr = entry.args[2];
            if (oaPtr) {
                RemoteObjectAttributes oa{};
                mr.read_exact(oaPtr, &oa, sizeof(oa));
                attrs = oa.Attributes;
            }
        }
        TCWT_HANDLE_OBSERVED h{};
        h.object_id = ++s.objectId;
        h.call_id = callId;
        h.pid = s.pid;
        h.tid = GetThreadId(t.handle);
        h.handle_value = hv;
        h.object_type_sid = s.writer.sid(finalType);
        h.nt_name_sid = s.writer.sid(queriedName);
        h.semantic_sid = s.writer.sid(semantic);
        h.granted_access = desired;
        h.attributes = attrs;
        if (proto->name == "NtCreateFile") {
            h.share_access = entry.args[6] <= UINT32_MAX ? static_cast<uint32_t>(entry.args[6]) : 0;
            h.create_options = entry.args[8] <= UINT32_MAX ? static_cast<uint32_t>(entry.args[8]) : 0;
        } else if (proto->name == "NtOpenFile") {
            h.share_access = entry.args[4] <= UINT32_MAX ? static_cast<uint32_t>(entry.args[4]) : 0;
            h.create_options = entry.args[5] <= UINT32_MAX ? static_cast<uint32_t>(entry.args[5]) : 0;
        } else if (proto->name == "NtCreateKey") {
            h.create_options = entry.args[5] <= UINT32_MAX ? static_cast<uint32_t>(entry.args[5]) : 0;
        }
        s.handleObjects[hv] = h.object_id;
        s.handleTypes[hv] = finalType;
        s.handleState[hv] = HandleStateInfo{h.object_id, finalType, desired, attrs, s.globalSyscalls, t.entry.before.rip};
        std::vector<uint8_t> p;
        append_pod(p, h);
        s.writer.write_record(TCWT_REC_HANDLE_OBSERVED, p);
        write_handle_event(s, h.tid, s.globalSyscalls, 0, hv, proto->name.rfind("NtOpen", 0) == 0 ? "open" : "create", h.object_id, t.entry.before.rip);
        write_replay_handle_map(s, callId, h.tid, hv, h.object_id, finalType, semantic);
        write_object_observed(s, h.object_id, callId, h.tid, hv, finalType, queriedName, semantic, "DuplicateHandle+NtQueryObject", desired, attrs);
        write_object_instance(s, h.object_id, h.tid, s.globalSyscalls, hv, finalType, proto->name, t.entry.before.rip, t.entryCallStackId, remote_process_heap(s));
        write_access_decision(s, callId, h.tid, proto->name, semantic, hv, h.object_id, desired, desired, 0, 0, 0, attrs, after.Rax);
        write_object_relation(s, callId, h.tid, h.object_id, 0, hv, 0, proto->name.rfind("NtOpen", 0) == 0 ? "lifecycle:open" : "lifecycle:create", proto->name);
        return h.object_id;
    };
    uint64_t newObject = 0;
    for (size_t i = 0; i < proto->args.size(); ++i) {
        const auto& ap = proto->args[i];
        if (ap.direction == TCWT_ARG_OUT && ap.decode_policy == TCWT_DEC_POINTER_TO_POINTER &&
            (ap.name.find("Handle") != std::string::npos || ap.type.find("HANDLE") != std::string::npos)) {
            std::string fallbackType = semantic_from_type_or_syscall("", proto->name);
            uint64_t observed = observe(i, fallbackType.c_str());
            if (!newObject) newObject = observed;
        }
    }
    if (proto->name == "NtDuplicateObject") {
        uint64_t srcHandle = entry.args[1];
        uint64_t dstObj = newObject;
        if (!dstObj && entry.captures.size() > 3) dstObj = observe(3, "Unknown");
        uint64_t srcObj = s.handleObjects[srcHandle];
        write_object_relation(s, callId, GetThreadId(t.handle), dstObj, srcObj, dstObj ? entry.args[3] : 0, srcHandle, "handle-duplicate-of", proto->name);
    }
    if (proto->name == "NtCreateSection" && newObject && entry.args[6]) {
        write_object_relation(s, callId, GetThreadId(t.handle), newObject, s.handleObjects[entry.args[6]], 0, entry.args[6], "section-from-file", proto->name);
    }
    if (proto->name == "NtCreateThreadEx" && newObject) {
        write_object_relation(s, callId, GetThreadId(t.handle), newObject, s.handleObjects[entry.args[3]], 0, entry.args[3], "thread-in-process", proto->name);
    }
    if (proto->name == "NtClose") {
        uint64_t hv = entry.args[0];
        TCWT_HANDLE_CLOSED c{};
        c.object_id = s.handleObjects[hv];
        if (!c.object_id && hv) {
            c.object_id = ++s.objectId;
            std::string type = is_pseudo_handle(hv) ? "PseudoHandle" : "Unknown";
            std::string name = is_pseudo_handle(hv) ? pseudo_handle_name(hv) : "";
            write_object_observed(s, c.object_id, callId, GetThreadId(t.handle), hv, type, name, semantic_from_type_or_syscall(type, proto->name), "unresolved-close", 0, 0);
        }
        c.call_id = callId;
        c.handle_value = hv;
        c.pid = s.pid;
        c.tid = GetThreadId(t.handle);
        std::vector<uint8_t> p;
        append_pod(p, c);
        s.writer.write_record(TCWT_REC_HANDLE_CLOSED, p);
        write_handle_event(s, c.tid, s.globalSyscalls, 0, hv, "close", c.object_id, t.entry.before.rip);
        write_object_relation(s, callId, c.tid, c.object_id, 0, hv, 0, "lifecycle:close", proto->name);
        s.handleObjects.erase(hv);
        s.handleTypes.erase(hv);
        s.handleState.erase(hv);
    }
}

static void write_syscall_semantics(TraceState& s, const SyscallPrototype* proto, const ThreadState& t, uint64_t callId, uint64_t status) {
    std::string name = proto ? proto->name : t.syscallName;
    std::string semantic = semantic_from_type_or_syscall("", name);
    auto arg32 = [&](size_t index) -> uint32_t { return index < std::size(t.entry.args) && t.entry.args[index] <= UINT32_MAX ? static_cast<uint32_t>(t.entry.args[index]) : 0; };
    if (name == "NtCreateFile" || name == "NtOpenFile" || name == "NtCreateSection") {
        observe_object_attributes(s, callId, GetThreadId(t.handle), t.entry, 2, name, semantic);
    } else if (name == "NtCreateKey" || name == "NtOpenKey" || name == "NtCreateEvent" || name == "NtOpenEvent") {
        observe_object_attributes(s, callId, GetThreadId(t.handle), t.entry, 2, name, semantic);
    }
    if (name == "NtCreateFile") {
        write_access_decision(s, callId, GetThreadId(t.handle), name, semantic, 0, 0, arg32(1), 0, arg32(6), arg32(7), arg32(8), 0, status);
    } else if (name == "NtOpenFile") {
        write_access_decision(s, callId, GetThreadId(t.handle), name, semantic, 0, 0, arg32(1), 0, arg32(4), 0, arg32(5), 0, status);
    } else if (name == "NtCreateSection") {
        write_access_decision(s, callId, GetThreadId(t.handle), name, semantic, 0, 0, arg32(1), 0, 0, 0, arg32(5), 0, status);
    } else if (name == "NtCreateKey") {
        write_access_decision(s, callId, GetThreadId(t.handle), name, semantic, 0, 0, arg32(1), 0, 0, 0, arg32(5), 0, status);
    } else if (name == "NtOpenKey" || name == "NtCreateEvent" || name == "NtOpenEvent") {
        write_access_decision(s, callId, GetThreadId(t.handle), name, semantic, 0, 0, arg32(1), 0, 0, 0, 0, 0, status);
    }
    if (name == "NtMapViewOfSection") {
        write_object_relation(s, callId, GetThreadId(t.handle), s.handleObjects[t.entry.args[0]], 0, t.entry.args[0], 0, "lifecycle:map-view", name);
    } else if (name == "NtUnmapViewOfSection") {
        write_object_relation(s, callId, GetThreadId(t.handle), 0, 0, 0, 0, "lifecycle:unmap-view", name);
    }
    if (proto) {
        for (size_t i = 0; i < proto->args.size() && i < std::size(t.entry.args); ++i) {
            if (proto->args[i].decode_policy == TCWT_DEC_HANDLE && is_pseudo_handle(t.entry.args[i])) {
                uint64_t oid = ++s.objectId;
                write_object_observed(s, oid, callId, GetThreadId(t.handle), t.entry.args[i], "PseudoHandle", pseudo_handle_name(t.entry.args[i]), semantic_from_type_or_syscall("PseudoHandle", name), "pseudo-handle-argument", 0, 0);
            }
        }
    }
    if (!proto) {
        write_semantic_gap(s, callId, t.syscallNumber, name, "no prototype available; raw context captured only", "version-specific syscall prototype and semantic model");
        update_readiness(s, name, t.ns, true);
    } else if (semantic == "unknown") {
        std::string subsystem = subsystem_from_syscall(name, t.ns);
        write_semantic_gap(s, callId, t.syscallNumber, name, "prototype exists but replay semantics are not modeled", required_model_for_subsystem(subsystem));
        update_readiness(s, name, t.ns, true);
    } else {
        update_readiness(s, name, t.ns, false);
    }
}

static std::vector<HANDLE> suspend_other_threads(TraceState& s, DWORD currentTid) {
    std::vector<HANDLE> suspended;
    for (const auto& [tid, t] : s.threads) {
        if (tid == currentTid || !t.handle || t.handle == INVALID_HANDLE_VALUE) continue;
        if (SuspendThread(t.handle) != static_cast<DWORD>(-1)) suspended.push_back(t.handle);
    }
    return suspended;
}

static void resume_threads(const std::vector<HANDLE>& threads) {
    for (HANDLE h : threads) ResumeThread(h);
}

static void restore_all_breakpoints(TraceState& s, const std::string& action) {
    if (!s.process) return;
    auto bps = s.bps.restore_all(s.process);
    for (const auto& bp : bps) write_breakpoint_state(s, bp.site_id, bp.address, action, 0);
}

static DWORD handle_pre_trace_entry_breakpoint(TraceState& s, DEBUG_EVENT& de) {
    auto& t = s.threads[de.dwThreadId];
    CONTEXT c{};
    c.ContextFlags = CONTEXT_ALL;
    if (!GetThreadContext(t.handle, &c)) {
        s.writer.write_text_record(TCWT_REC_ERROR, "GetThreadContext failed at pre-syscall entry breakpoint");
        return DBG_CONTINUE;
    }
    c.Rip = s.exeEntryRip;
    bool restored = s.bps.restore(s.process, s.exeEntryRip);
    write_breakpoint_state(s, s.preTraceEntrySiteId, s.exeEntryRip, "restore-pre-syscall-entry", restored ? 0 : GetLastError());
    MemoryReader mr(s.process);
    s.preTracePrevStack = capture_pre_trace_stack(s, mr, c.Rsp, "pre-syscall-stack-entry");
    s.preTracePrevContext = context_from_win(c);
    s.preTraceTid = de.dwThreadId;
    s.preTraceStep = 0;
    s.preTraceActive = true;
    s.preTraceArmed = false;
    write_pre_syscall_trace_begin(s, de.dwThreadId, c, s.preTracePrevStack);
    c.EFlags |= 0x100;
    SetThreadContext(t.handle, &c);
    return DBG_CONTINUE;
}

static bool finish_pre_trace_at_syscall(TraceState& s, DEBUG_EVENT& de, CONTEXT& c, uint64_t siteAddr, const Breakpoint* bp, uint32_t syscallNumber, const std::string& syscallName) {
    if (!s.preTraceActive || s.preTraceTid != de.dwThreadId) return false;
    MemoryReader mr(s.process);
    TCWT_BLOB_REF stack = capture_pre_trace_stack(s, mr, c.Rsp, "pre-syscall-stack-final");
    write_pre_syscall_trace_end(s, de.dwThreadId, c, bp ? bp->site_id : 0, siteAddr, syscallNumber, syscallName, stack, "first-syscall");
    s.preTraceActive = false;
    s.preTraceDone = true;
    return true;
}

static DWORD handle_pre_trace_single_step(TraceState& s, DEBUG_EVENT& de) {
    auto& t = s.threads[de.dwThreadId];
    CONTEXT c{};
    c.ContextFlags = CONTEXT_ALL;
    if (!GetThreadContext(t.handle, &c)) {
        s.writer.write_text_record(TCWT_REC_ERROR, "GetThreadContext failed during pre-syscall single-step");
        return DBG_CONTINUE;
    }
    c.EFlags &= ~0x100ull;
    TCWT_CONTEXT_X64 after = context_from_win(c);
    MemoryReader mr(s.process);
    TCWT_BLOB_REF stackAfter = capture_pre_trace_stack(s, mr, c.Rsp, "pre-syscall-stack-step");
    uint64_t stepIndex = ++s.preTraceStep;
    write_pre_syscall_trace_step(s, de.dwThreadId, stepIndex, s.preTracePrevContext, after, s.preTracePrevStack, stackAfter, "single-step");
    if (s.preTracePrevStack.blob_id && stackAfter.blob_id && s.preTracePrevStack.blob_id != stackAfter.blob_id) {
        write_pre_syscall_memory_write(s, stepIndex, de.dwThreadId, after.rsp, stackAfter.size, s.preTracePrevStack.blob_id, stackAfter.blob_id, "stack-after-step", "pre-syscall-stack");
    }
    s.preTracePrevContext = after;
    s.preTracePrevStack = stackAfter;
    if (s.preTraceStep >= s.preTraceStepLimit) {
        write_pre_syscall_trace_end(s, de.dwThreadId, c, 0, 0, 0, "", stackAfter, "step-limit");
        s.preTraceActive = false;
        s.preTraceDone = true;
        SetThreadContext(t.handle, &c);
        return DBG_CONTINUE;
    }
    c.EFlags |= 0x100;
    SetThreadContext(t.handle, &c);
    return DBG_CONTINUE;
}

static void start_between_trace_after_syscall(TraceState& s, DEBUG_EVENT& de, const CONTEXT& c, const TCWT_SYSCALL_COMPLETE& sc) {
    if (s.betweenTraceActive || sc.global_syscall_seq < 1) return;
    MemoryReader mr(s.process);
    s.betweenTraceActive = true;
    s.betweenTracePendingStart = true;
    s.betweenTraceTid = de.dwThreadId;
    s.betweenTraceBoundary = sc.global_syscall_seq;
    s.betweenTraceStep = 0;
    s.betweenTraceFromCallId = sc.call_id;
    s.betweenTraceFromGlobalSeq = sc.global_syscall_seq;
    s.betweenTraceCallStackId = s.threads[de.dwThreadId].exitCallStackId;
    s.betweenTraceFromSyscallNumber = sc.syscall_number;
    s.betweenTraceFromSyscallName = s.threads[de.dwThreadId].syscallName;
    s.betweenTracePrevContext = context_from_win(c);
    s.betweenTracePrevStack = capture_between_stack(s, mr, c.Rsp, "between-syscall-stack-begin");
    s.betweenSeenPointerRanges.clear();
    s.betweenSeenReadRanges.clear();
    s.decisionRipHistory.clear();
    s.decisionBranches.clear();
    collect_between_memory_samples(s, mr);
    write_between_syscall_trace_begin(s, de.dwThreadId, c, s.betweenTracePrevStack);
    write_between_live_context(s, de.dwThreadId, 0, "between-start", s.betweenTracePrevStack.blob_id);
    write_heap_snapshot_fields(s, de.dwThreadId, s.betweenTraceBoundary, 0, "between-start");
    write_handle_state_rows(s, de.dwThreadId, s.betweenTraceBoundary);
    write_loader_state(s, de.dwThreadId, s.betweenTraceBoundary);
    write_focus_heap_nodes(s, de.dwThreadId, s.betweenTraceBoundary);
    prepare_between_pending_access(s, mr, s.betweenTracePrevContext);
}

static void finish_between_trace_at_boundary(TraceState& s, DEBUG_EVENT& de, CONTEXT& c, uint64_t siteAddr, const Breakpoint* bp, uint32_t syscallNumber, const std::string& syscallName, const std::string& reason) {
    if (!s.betweenTraceActive || s.betweenTraceTid != de.dwThreadId) return;
    MemoryReader mr(s.process);
    TCWT_BLOB_REF stack = capture_between_stack(s, mr, c.Rsp, "between-syscall-stack-final");
    write_between_syscall_trace_end(s, de.dwThreadId, c, bp ? bp->site_id : 0, siteAddr, syscallNumber, syscallName, stack, reason);
    write_between_live_context(s, de.dwThreadId, s.betweenTraceStep, "between-end", stack.blob_id);
    write_heap_snapshot_fields(s, de.dwThreadId, s.betweenTraceBoundary, s.betweenTraceStep, "between-end");
    write_handle_state_rows(s, de.dwThreadId, s.betweenTraceBoundary);
    write_loader_state(s, de.dwThreadId, s.betweenTraceBoundary);
    for (const auto& sample : s.betweenTraceSamples) {
        auto after = mr.read(sample.address, sample.size, sample.size);
        TCWT_BLOB_REF afterRef = s.writer.write_blob_ex(sample.address, after.requested, after.status, after.bytes, "between-syscall-region-after", sample.source);
        if (sample.before.blob_id && afterRef.blob_id && sample.before.blob_id != afterRef.blob_id) {
            write_between_syscall_memory_write(s, s.betweenTraceStep, de.dwThreadId, sample.address, afterRef.size, sample.before.blob_id, afterRef.blob_id, sample.kind, sample.source);
        }
    }
    s.betweenTraceSamples.clear();
    s.betweenTraceActive = false;
    s.betweenTracePendingStart = false;
    s.betweenPendingAccessValid = false;
}

static DWORD handle_between_trace_single_step(TraceState& s, DEBUG_EVENT& de) {
    auto& t = s.threads[de.dwThreadId];
    CONTEXT c{};
    c.ContextFlags = CONTEXT_ALL;
    if (!GetThreadContext(t.handle, &c)) {
        s.writer.write_text_record(TCWT_REC_ERROR, "GetThreadContext failed during between-syscall single-step");
        return DBG_CONTINUE;
    }
    c.EFlags &= ~0x100ull;
    s.betweenTracePendingStart = false;
    TCWT_CONTEXT_X64 after = context_from_win(c);
    MemoryReader mr(s.process);
    TCWT_BLOB_REF stackAfter = capture_between_stack(s, mr, c.Rsp, "between-syscall-stack-step");
    uint64_t stepIndex = ++s.betweenTraceStep;
    TCWT_CONTEXT_X64 beforeCtx = s.betweenTracePrevContext;
    remember_decision_rip(s, beforeCtx.rip);
    remember_decision_branch(s, stepIndex, beforeCtx.rip, after.rip, mr);
    if (stepIndex <= 16) {
        write_decision_rip_window_row(s, de.dwThreadId, s.betweenTraceCallStackId, s.betweenTraceBoundary, stepIndex, static_cast<int32_t>(stepIndex), "post-exit", after.rip);
    }
    write_between_syscall_trace_step(s, de.dwThreadId, stepIndex, s.betweenTracePrevContext, after, s.betweenTracePrevStack, stackAfter, "single-step");
    if (s.betweenPendingAccessValid) {
        const DecodedMemoryOperand& memop = s.betweenPendingAccess;
        std::string rangeKey = std::to_string(memop.effective & ~0xfffull) + ":" + std::to_string(memop.size) + ":" + memop.access;
        bool firstReadRange = s.betweenSeenReadRanges.insert(rangeKey).second;
        auto afterRead = mr.read(memop.effective, memop.size, memop.size);
        TCWT_BLOB_REF afterRef = s.writer.write_blob_ex(memop.effective, afterRead.requested, afterRead.status, afterRead.bytes, "between-memory-access-after", memop.access);
        if (firstReadRange || memop.access != "read" || s.betweenPendingAccessBefore.blob_id != afterRef.blob_id) {
            write_between_memory_access(s, stepIndex, de.dwThreadId, s.betweenPendingRip, memop, s.betweenPendingAccessBefore, afterRef, s.betweenPendingInstruction);
        }
        if (memop.access != "read") {
            if (is_between_heap_address(s, memop.effective)) {
                write_heap_write_event(s, de.dwThreadId, stepIndex, memop.effective, memop.size, s.betweenPendingAccessBefore.blob_id, afterRef.blob_id, s.betweenPendingRip, "guest-instruction");
                uint64_t heapOff = memop.effective - s.betweenTraceHeapBase;
                uint64_t fieldOff = heapOff & ~0x7ull;
                if (fieldOff < 0x800) {
                    uint64_t oldValue = 0;
                    uint64_t newValue = 0;
                    auto prev = s.heapFieldValues.find(fieldOff);
                    if (prev != s.heapFieldValues.end() && prev->second.valid) oldValue = prev->second.value;
                    else if (s.betweenPendingAccessBeforeBytes.size() >= sizeof(oldValue)) memcpy(&oldValue, s.betweenPendingAccessBeforeBytes.data(), sizeof(oldValue));
                    if (mr.read_exact(s.betweenTraceHeapBase + fieldOff, &newValue, sizeof(newValue)) && oldValue != newValue) {
                        write_heap_field_event(s, de.dwThreadId, stepIndex, fieldOff, oldValue, newValue, s.betweenPendingRip);
                        s.heapFieldValues[fieldOff] = {newValue, true};
                    }
                }
            }
            std::string targetKind = loader_target_kind(s, de.dwThreadId, memop.effective);
            if (!targetKind.empty()) {
                write_loader_write_event(s, de.dwThreadId, stepIndex, targetKind, memop.effective, memop.size, s.betweenPendingAccessBefore.blob_id, afterRef.blob_id, s.betweenPendingRip);
            }
        }
    }
    const struct { const char* name; uint64_t value; } regs[] = {
        {"rax", after.rax}, {"rbx", after.rbx}, {"rcx", after.rcx}, {"rdx", after.rdx}, {"rsi", after.rsi}, {"rdi", after.rdi},
        {"rbp", after.rbp}, {"rsp", after.rsp}, {"r8", after.r8}, {"r9", after.r9}, {"r10", after.r10}, {"r11", after.r11}
    };
    for (const auto& reg : regs) write_between_pointer_blob(s, stepIndex, de.dwThreadId, reg.value, std::string("reg:") + reg.name, "live-pointer");
    for (uint32_t i = 0; i < 8; ++i) {
        uint64_t ptr = 0;
        uint64_t slot = after.rsp + i * sizeof(uint64_t);
        if (mr.read_exact(slot, &ptr, sizeof(ptr))) write_between_pointer_blob(s, stepIndex, de.dwThreadId, ptr, "stack-slot:" + std::to_string(i), "live-stack-pointer");
    }
    if (s.betweenTracePrevStack.blob_id && stackAfter.blob_id && s.betweenTracePrevStack.blob_id != stackAfter.blob_id) {
        write_between_syscall_memory_write(s, stepIndex, de.dwThreadId, after.rsp, stackAfter.size, s.betweenTracePrevStack.blob_id, stackAfter.blob_id, "stack-after-step", "between-syscall-stack");
    }
    s.betweenTracePrevContext = after;
    s.betweenTracePrevStack = stackAfter;
    prepare_between_pending_access(s, mr, s.betweenTracePrevContext);
    if (s.betweenTraceStep >= s.betweenTraceStepLimit) {
        finish_between_trace_at_boundary(s, de, c, 0, nullptr, 0, "", "step-limit");
        SetThreadContext(t.handle, &c);
        return DBG_CONTINUE;
    }
    c.EFlags |= 0x100;
    SetThreadContext(t.handle, &c);
    return DBG_CONTINUE;
}

static DWORD handle_breakpoint(TraceState& s, DEBUG_EVENT& de, uint64_t ripAfterInt3) {
    uint64_t siteAddr = ripAfterInt3 - 1;
    auto* bp = s.bps.find(siteAddr);
    if (!bp) return DBG_CONTINUE;
    if (s.preTraceArmed && !s.preTraceDone && siteAddr == s.exeEntryRip) return handle_pre_trace_entry_breakpoint(s, de);
    auto& t = s.threads[de.dwThreadId];
    CONTEXT c{};
    c.ContextFlags = CONTEXT_ALL;
    if (!GetThreadContext(t.handle, &c)) { s.writer.write_text_record(TCWT_REC_ERROR, "GetThreadContext failed at breakpoint"); return DBG_CONTINUE; }
    c.Rip = siteAddr;
    t.suspendedSiblings = suspend_other_threads(s, de.dwThreadId);
    bool restored = s.bps.restore(s.process, siteAddr);
    write_breakpoint_state(s, bp->site_id, siteAddr, "restore", restored ? 0 : GetLastError());
    resume_threads(t.suspendedSiblings);
    t.suspendedSiblings.clear();
    MemoryReader mr(s.process);
    auto it = s.sitesByAddress.find(siteAddr);
    std::string name = it == s.sitesByAddress.end() ? "" : it->second.name;
    uint32_t num = static_cast<uint32_t>(c.Rax & 0xffffffffu);
    finish_pre_trace_at_syscall(s, de, c, siteAddr, bp, num, name);
    finish_between_trace_at_boundary(s, de, c, siteAddr, bp, num, name, "next-syscall");
    bool accepted = thread_allowed(s, de.dwThreadId) && s.filter.accepts(num, name);
    const SyscallPrototype* proto = s.protos.by_name(name);
    if (!proto) proto = s.protos.by_number(num);
    t.pending = true;
    t.record = accepted;
    t.pendingSiteAddress = siteAddr;
    t.pendingSiteId = bp->site_id;
    t.syscallNumber = num;
    t.syscallName = name;
    t.ns = it == s.sitesByAddress.end() ? TCWT_NS_UNKNOWN : it->second.rec.syscall_namespace;
    t.pendingCallId = accepted ? ++s.nextCallId : 0;
    uint64_t boundaryIndex = s.globalSyscalls + 1;
    t.entryCallStackId = write_decision_call_stack(s, de.dwThreadId, boundaryIndex, 0, c, "entry");
    t.exitCallStackId = 0;
    t.helperChainId = write_helper_chain(s, de.dwThreadId, boundaryIndex, boundaryIndex, c);
    write_decision_pre_syscall_windows(s, de.dwThreadId, t.entryCallStackId, boundaryIndex);
    if (accepted) {
        t.entry = capture_entry(s.writer, mr, c, proto, effective_stack_bytes(s), effective_blob_bytes(s), t.pendingCallId);
        write_helper_alloc_context(s, t, de.dwThreadId, boundaryIndex, t.helperChainId);
    }
    c.EFlags |= 0x100;
    SetThreadContext(t.handle, &c);
    return DBG_CONTINUE;
}

static DWORD handle_single_step(TraceState& s, DEBUG_EVENT& de) {
    if (s.preTraceActive && s.preTraceTid == de.dwThreadId) return handle_pre_trace_single_step(s, de);
    if (s.betweenTraceActive && s.betweenTraceTid == de.dwThreadId) return handle_between_trace_single_step(s, de);
    auto& t = s.threads[de.dwThreadId];
    if (!t.pending) return DBG_EXCEPTION_NOT_HANDLED;
    CONTEXT c{};
    c.ContextFlags = CONTEXT_ALL;
    GetThreadContext(t.handle, &c);
    c.EFlags &= ~0x100ull;
    SetThreadContext(t.handle, &c);
    bool startBetween = false;
    TCWT_SYSCALL_COMPLETE completedSc{};
    if (t.record) {
        MemoryReader mr(s.process);
        const SyscallPrototype* proto = s.protos.by_name(t.syscallName);
        if (!proto) proto = s.protos.by_number(t.syscallNumber);
        capture_exit(s.writer, mr, c, proto, t.entry, effective_stack_bytes(s), effective_blob_bytes(s));
        TCWT_SYSCALL_COMPLETE sc{};
        uint64_t callId = t.pendingCallId ? t.pendingCallId : ++s.nextCallId;
        sc.call_id = callId;
        sc.pid = s.pid;
        sc.tid = de.dwThreadId;
        sc.thread_seq = t.seq;
        sc.global_syscall_seq = ++s.globalSyscalls;
        sc.per_thread_syscall_seq = ++t.perThreadSyscalls;
        sc.site_id = t.pendingSiteId;
        sc.arch = TCWT_ARCH_X64;
        sc.syscall_namespace = t.ns;
        sc.status_kind = TCWT_VAL_NTSTATUS;
        sc.syscall_number = t.syscallNumber;
        sc.syscall_name_sid = s.writer.sid(t.syscallName);
        sc.prototype_id = proto ? proto->id : 0;
        sc.arg_count = static_cast<uint32_t>(t.entry.captures.size());
        sc.qpc_enter = t.entry.qpcEnter;
        sc.qpc_exit = qpc_now();
        sc.filetime_enter_utc = t.entry.ftEnter;
        sc.filetime_exit_utc = filetime_now();
        sc.rip_enter = t.entry.before.rip;
        sc.rsp_enter = t.entry.before.rsp;
        sc.return_address = t.entry.returnAddress;
        sc.raw_rax_return = c.Rax;
        sc.interpreted_status = c.Rax;
        sc.before = t.entry.before;
        sc.after = context_from_win(c);
        sc.stack_before = t.entry.stackBefore;
        sc.stack_after = t.entry.stackAfter;
        completedSc = sc;
        startBetween = true;
        t.exitCallStackId = write_decision_call_stack(s, de.dwThreadId, sc.global_syscall_seq, 0, c, "exit");
        std::vector<uint8_t> p;
        append_pod(p, sc);
        for (const auto& ca : t.entry.captures) append_pod(p, ca.rec);
        s.writer.write_record(TCWT_REC_SYSCALL_COMPLETE, p);
        write_syscall_module_context(s, t, callId, de.dwThreadId);
        write_module_snapshot(s, callId, de.dwThreadId, "syscall-boundary");
        write_process_state_snapshot(s, callId, de.dwThreadId, "syscall-boundary");
        write_memory_write_record(s, callId, de.dwThreadId, sc.rsp_enter, sc.stack_after.size, sc.stack_before.blob_id, sc.stack_after.blob_id, "stack", "stack-after");
        for (const auto& ca : t.entry.captures) {
            if (ca.rec.pointee_after.blob_id) {
                uint64_t dest = ca.rec.raw_value_after ? ca.rec.raw_value_after : ca.rec.raw_value_before;
                write_memory_write_record(s, callId, de.dwThreadId, dest, ca.rec.pointee_after.size, ca.rec.pointee_before.blob_id, ca.rec.pointee_after.blob_id, ca.proto.name, ca.proto.value_kind == TCWT_VAL_BUFFER ? "pointee-buffer-after" : "pointee-after");
            }
        }
        write_replay_syscall_result(s, t, callId, c.Rax);
        write_syscall_semantics(s, proto, t, callId, c.Rax);
        write_handle_records(s, proto, t, c, t.entry, callId);
        write_handle_table_snapshot(s, callId, de.dwThreadId, "post-syscall");
        write_replay_effects(s, t, callId, c.Rax);
        rescan_direct_region_after_protect(s, t);
        ++s.capturedEvents;
        if (!s.startMinidumpWritten && minidump_wanted(s, L"start")) {
            s.startMinidumpWritten = write_minidump_record(s, "start", de.dwThreadId);
        }
    }
    auto suspended = suspend_other_threads(s, de.dwThreadId);
    bool reinstalled = s.bps.reinstall(s.process, t.pendingSiteAddress);
    write_breakpoint_state(s, t.pendingSiteId, t.pendingSiteAddress, "reinstall", reinstalled ? 0 : GetLastError());
    if (startBetween) {
        start_between_trace_after_syscall(s, de, c, completedSc);
        if (s.betweenTraceActive && s.betweenTraceTid == de.dwThreadId) {
            c.EFlags |= 0x100;
            SetThreadContext(t.handle, &c);
        }
    }
    resume_threads(suspended);
    resume_threads(t.suspendedSiblings);
    t.suspendedSiblings.clear();
    t.pending = false;
    t.record = false;
    t.pendingCallId = 0;
    t.entryCallStackId = 0;
    t.exitCallStackId = 0;
    t.helperChainId = 0;
    return DBG_CONTINUE;
}

static void write_unfinished(TraceState& s) {
    for (auto& [tid, t] : s.threads) {
        if (!t.pending) continue;
        if (t.record) {
            std::vector<uint8_t> p;
            append_pod(p, tid);
            append_pod(p, t.pendingSiteId);
            append_pod(p, t.syscallNumber);
            append_pod(p, s.writer.sid(t.syscallName));
            s.writer.write_record(TCWT_REC_SYSCALL_UNFINISHED, p);
        }
        resume_threads(t.suspendedSiblings);
        t.suspendedSiblings.clear();
    }
}

static void write_process_exit_cleanup(TraceState& s, DWORD tid, uint64_t callId) {
    for (const auto& [handleValue, objectId] : s.handleObjects) {
        TCWT_HANDLE_CLOSED c{};
        c.object_id = objectId ? objectId : ++s.objectId;
        c.call_id = callId;
        c.handle_value = handleValue;
        c.pid = s.pid;
        c.tid = tid;
        std::vector<uint8_t> p;
        append_pod(p, c);
        s.writer.write_record(TCWT_REC_HANDLE_CLOSED, p);
        write_object_relation(s, callId, tid, c.object_id, 0, handleValue, 0, "lifecycle:process-exit-cleanup", "EXIT_PROCESS_DEBUG_EVENT");
    }
    s.handleObjects.clear();
    s.handleTypes.clear();
    s.handleState.clear();
}

static bool write_minidump_record(TraceState& s, const std::string& reason, DWORD tid, const EXCEPTION_RECORD* exceptionRecord) {
    wchar_t tempDir[MAX_PATH]{};
    wchar_t tempFile[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tempDir) || !GetTempFileNameW(tempDir, L"tmd", 0, tempFile)) {
        s.writer.write_text_record(TCWT_REC_WARNING, "failed to create minidump temp path");
        return false;
    }
    HANDLE file = CreateFileW(tempFile, GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        s.writer.write_text_record(TCWT_REC_WARNING, "failed to create minidump temp file");
        DeleteFileW(tempFile);
        return false;
    }
    MINIDUMP_EXCEPTION_INFORMATION mei{};
    MINIDUMP_EXCEPTION_INFORMATION* meiPtr = nullptr;
    EXCEPTION_POINTERS ep{};
    if (exceptionRecord) {
        ep.ExceptionRecord = const_cast<EXCEPTION_RECORD*>(exceptionRecord);
        ep.ContextRecord = nullptr;
        mei.ThreadId = tid;
        mei.ExceptionPointers = &ep;
        mei.ClientPointers = FALSE;
        meiPtr = &mei;
    }
    BOOL ok = MiniDumpWriteDump(s.process, s.pid, file, MiniDumpNormal, meiPtr, nullptr, nullptr);
    FlushFileBuffers(file);
    LARGE_INTEGER sz{};
    GetFileSizeEx(file, &sz);
    SetFilePointer(file, 0, nullptr, FILE_BEGIN);
    std::vector<uint8_t> dump(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    if (!dump.empty()) ReadFile(file, dump.data(), static_cast<DWORD>(dump.size()), &got, nullptr);
    CloseHandle(file);
    DeleteFileW(tempFile);
    if (!ok) {
        s.writer.write_text_record(TCWT_REC_WARNING, "MiniDumpWriteDump failed: " + std::to_string(GetLastError()));
        return false;
    }
    dump.resize(got);
    std::vector<uint8_t> p;
    append_pod(p, s.writer.sid(reason));
    append_pod(p, s.pid);
    append_pod(p, tid);
    append_pod(p, static_cast<uint64_t>(dump.size()));
    if (!dump.empty()) append_bytes(p, dump.data(), dump.size());
    s.writer.write_record(TCWT_REC_MINIDUMP_BLOB, p);
    return true;
}

int run_trace(const TraceOptions& options) {
    TraceState s{};
    s.opt = options;
    std::wstring errw;
    if (!s.filter.parse(options.syscalls, errw)) { std::wcerr << errw << L"\n"; return 2; }
    std::string argDbFormat;
    if (!options.argDb.empty() && !s.protos.load_file(options.argDb, errw, &argDbFormat)) { std::wcerr << errw << L"\n"; return 2; }
    uint64_t flags = TCWT_FLAG_HAS_FULL_CONTEXTS | TCWT_FLAG_HAS_POINTER_SNAPSHOTS | TCWT_FLAG_HAS_PRE_SYSCALL_TRACE;
    if (options.captureHandles) flags |= TCWT_FLAG_HAS_HANDLE_MODEL;
    if (lower_w(options.minidump) != L"none") flags |= TCWT_FLAG_HAS_MINIDUMP_BLOBS;
    if (has_token(options.captureSites, L"win32u")) flags |= TCWT_FLAG_CAPTURED_WIN32U;
    if (has_token(options.captureSites, L"direct")) flags |= TCWT_FLAG_CAPTURED_DIRECT_SYSCALLS;
    if (!s.writer.open(options.out, flags)) { std::wcerr << L"failed to open output\n"; return 2; }
    s.writer.set_suppress_blob_contents(false);
    std::vector<uint8_t> tb;
    append_u32_string(tb, raw_string(s, join_command_line(options.child)));
    append_u32_string(tb, raw_string(s, options.cwd));
    append_u32_string(tb, narrow(options.privacy));
    s.writer.write_record(TCWT_REC_TRACE_BEGIN, tb);
    write_arg_db_source(s, L"", "builtin");
    write_arg_db_source(s, options.argDb, argDbFormat);
    write_prototypes(s);

    HANDLE hIn = open_std_file(options.stdinPath, GENERIC_READ, OPEN_EXISTING);
    HANDLE hOut = open_std_file(options.stdoutPath, GENERIC_WRITE, CREATE_ALWAYS);
    HANDLE hErr = open_std_file(options.stderrPath, GENERIC_WRITE, CREATE_ALWAYS);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (hIn || hOut || hErr) {
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdInput = hIn ? hIn : GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = hOut ? hOut : GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = hErr ? hErr : GetStdHandle(STD_ERROR_HANDLE);
    }
    PROCESS_INFORMATION pi{};
    std::wstring cmd = join_command_line(options.child);
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(0);
    auto env = build_env_block(options.env);
    DWORD createFlags = DEBUG_ONLY_THIS_PROCESS | (options.suspendedStart ? CREATE_SUSPENDED : 0);
    BOOL ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, TRUE, createFlags, env.empty() ? nullptr : env.data(), options.cwd.empty() ? nullptr : options.cwd.c_str(), &si, &pi);
    if (hIn) CloseHandle(hIn); if (hOut) CloseHandle(hOut); if (hErr) CloseHandle(hErr);
    if (!ok) {
        s.writer.write_text_record(TCWT_REC_ERROR, "CreateProcessW failed: " + std::to_string(GetLastError()));
        s.writer.close(false);
        return 2;
    }
    s.process = pi.hProcess;
    s.pid = pi.dwProcessId;
    s.mainTid = pi.dwThreadId;
    s.threads[pi.dwThreadId].handle = pi.hThread;
    s.threads[pi.dwThreadId].seq = ++s.nextThreadSeq;

    uint64_t start = GetTickCount64();
    bool running = true;
    bool resumedInitial = !options.suspendedStart;
    while (running) {
        if (options.timeoutMs && GetTickCount64() - start > options.timeoutMs) {
            s.writer.write_text_record(TCWT_REC_WARNING, "timeout reached");
            write_unfinished(s);
            restore_all_breakpoints(s, options.detachOnTimeout ? "restore-detach" : "restore-timeout");
            if (options.killOnTimeout) TerminateProcess(s.process, 0xffffffffu);
            else if (options.detachOnTimeout) DebugActiveProcessStop(s.pid);
            break;
        }
        if (options.maxEvents && s.capturedEvents >= options.maxEvents) {
            s.writer.write_text_record(TCWT_REC_WARNING, "max-events reached");
            write_unfinished(s);
            restore_all_breakpoints(s, "restore-max-events");
            TerminateProcess(s.process, 0);
            break;
        }
        DEBUG_EVENT de{};
        if (!WaitForDebugEvent(&de, 100)) continue;
        DWORD cont = DBG_CONTINUE;
        switch (de.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            s.process = de.u.CreateProcessInfo.hProcess;
            ModuleInfo m{};
            m.id = ++s.nextModuleId;
            m.base = reinterpret_cast<uint64_t>(de.u.CreateProcessInfo.lpBaseOfImage);
            m.size = remote_image_size(s.process, m.base);
            m.path = path_from_file_handle(de.u.CreateProcessInfo.hFile);
            s.exeBase = m.base;
            s.exeEntryRip = remote_image_entry(s.process, m.base);
            write_module(s, TCWT_REC_MODULE_LOAD, m);
            write_simple_string_record(s.writer, TCWT_REC_PROCESS_START, raw_string(s, join_command_line(options.child)), s.pid, m.base);
            write_thread(s, TCWT_REC_THREAD_START, de.dwThreadId);
            if (s.exeEntryRip) {
                std::string bpErr;
                s.preTraceArmed = s.bps.install(s.process, s.exeEntryRip, s.preTraceEntrySiteId, &bpErr);
                write_breakpoint_state(s, s.preTraceEntrySiteId, s.exeEntryRip, "install-pre-syscall-entry", s.preTraceArmed ? 0 : GetLastError());
                if (!s.preTraceArmed && !bpErr.empty()) s.writer.write_text_record(TCWT_REC_WARNING, bpErr);
            }
            enumerate_modules_and_discover(s);
            discover_direct_once(s);
            if (lower_w(s.opt.snapshot) == L"full-start") snapshot_memory_regions(s, "full-start");
            if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
            if (options.suspendedStart && !resumedInitial) { ResumeThread(pi.hThread); resumedInitial = true; }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            write_unfinished(s);
            restore_all_breakpoints(s, "restore-final");
            write_process_exit_cleanup(s, de.dwThreadId, ++s.nextCallId);
            if (lower_w(s.opt.snapshot) == L"full-exit") snapshot_memory_regions(s, "full-exit");
            if (minidump_wanted(s, L"exit")) write_minidump_record(s, "exit", de.dwThreadId);
            write_simple_string_record(s.writer, TCWT_REC_PROCESS_END, "exit", de.u.ExitProcess.dwExitCode, 0);
            running = false;
            break;
        case CREATE_THREAD_DEBUG_EVENT: {
            auto& t = s.threads[de.dwThreadId];
            t.handle = de.u.CreateThread.hThread;
            t.seq = ++s.nextThreadSeq;
            write_thread(s, TCWT_REC_THREAD_START, de.dwThreadId);
            break;
        }
        case EXIT_THREAD_DEBUG_EVENT:
            write_thread(s, TCWT_REC_THREAD_END, de.dwThreadId);
            break;
        case LOAD_DLL_DEBUG_EVENT: {
            ModuleInfo m{};
            m.id = ++s.nextModuleId;
            m.base = reinterpret_cast<uint64_t>(de.u.LoadDll.lpBaseOfDll);
            m.size = remote_image_size(s.process, m.base);
            m.path = path_from_file_handle(de.u.LoadDll.hFile);
            if (m.path.empty()) m.path = image_name_from_debug_info(s.process, de.u.LoadDll.lpImageName, de.u.LoadDll.fUnicode);
            std::wstring base = lower_w(basename_w(m.path));
            m.isNtdll = base == L"ntdll.dll";
            m.isWin32u = base == L"win32u.dll";
            write_module(s, TCWT_REC_MODULE_LOAD, m);
            discover_and_patch(s, m);
            enumerate_modules_and_discover(s);
            discover_direct_once(s);
            if (!s.startMinidumpWritten && minidump_wanted(s, L"start")) {
                s.startMinidumpWritten = write_minidump_record(s, "start", de.dwThreadId);
            }
            if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
            break;
        }
        case UNLOAD_DLL_DEBUG_EVENT: {
            ModuleInfo m{};
            m.base = reinterpret_cast<uint64_t>(de.u.UnloadDll.lpBaseOfDll);
            write_module(s, TCWT_REC_MODULE_UNLOAD, m);
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            auto code = de.u.Exception.ExceptionRecord.ExceptionCode;
            uint64_t addr = reinterpret_cast<uint64_t>(de.u.Exception.ExceptionRecord.ExceptionAddress);
            if (code == EXCEPTION_BREAKPOINT) cont = handle_breakpoint(s, de, addr + 1);
            else if (code == EXCEPTION_SINGLE_STEP) cont = handle_single_step(s, de);
            else {
                std::vector<uint8_t> p;
                append_pod(p, code);
                append_pod(p, addr);
                append_pod(p, de.dwThreadId);
                s.writer.write_record(TCWT_REC_EXCEPTION, p);
                if (minidump_wanted(s, L"exception")) write_minidump_record(s, "exception", de.dwThreadId, &de.u.Exception.ExceptionRecord);
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        }
        case OUTPUT_DEBUG_STRING_EVENT:
            break;
        default:
            break;
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }
    write_readiness_summary(s);
    s.writer.close(true);
    if (pi.hThread) CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    return 0;
}
