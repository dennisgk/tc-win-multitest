#include "decoder.h"
#include "util.h"
#include <algorithm>

enum : uint16_t {
    TLV_LENGTH = 1, TLV_MAX_LENGTH = 2, TLV_BUFFER = 3, TLV_TEXT = 4, TLV_ROOT_HANDLE = 5,
    TLV_OBJECT_NAME = 6, TLV_ATTRIBUTES = 7, TLV_STATUS = 8, TLV_INFORMATION = 9,
    TLV_UNIQUE_PROCESS = 10, TLV_UNIQUE_THREAD = 11, TLV_CLASS = 12, TLV_BASE = 13,
    TLV_REGION_SIZE = 14, TLV_PROTECT = 15, TLV_STATE = 16, TLV_TYPE = 17
};

static void tlv_u64(std::vector<uint8_t>& out, uint16_t tag, uint64_t value) {
    TCWT_TLV_HEADER h{tag, 1, sizeof(value)};
    append_pod(out, h);
    append_pod(out, value);
}

static void tlv_utf8(std::vector<uint8_t>& out, uint16_t tag, const std::string& value) {
    TCWT_TLV_HEADER h{tag, 3, static_cast<uint32_t>(value.size())};
    append_pod(out, h);
    if (!value.empty()) append_bytes(out, value.data(), value.size());
}

static std::wstring read_unicode_string(const MemoryReader& mr, uint64_t address) {
    if (!address) return L"";
    struct US { uint16_t Length; uint16_t MaximumLength; uint64_t Buffer; } us{};
    if (!mr.read_exact(address, &us, sizeof(us)) || !us.Buffer || !us.Length) return L"";
    auto r = mr.read(us.Buffer, us.Length, us.Length);
    if (r.status || r.bytes.size() < sizeof(wchar_t)) return L"";
    return std::wstring(reinterpret_cast<const wchar_t*>(r.bytes.data()), r.bytes.size() / sizeof(wchar_t));
}

static TCWT_BLOB_REF write_decoded_value(TcwtWriter& writer, uint64_t callId, uint16_t argIndex, bool after, const ArgPrototype& ap, uint64_t source, uint64_t sourceSize, uint32_t status, const std::vector<uint8_t>& tlv) {
    TCWT_DECODED_VALUE dv{};
    dv.version = 1;
    dv.header_size = sizeof(dv);
    dv.value_kind = ap.value_kind;
    dv.decode_policy = ap.decode_policy;
    dv.call_id = callId;
    dv.arg_index = argIndex;
    dv.stage = after ? 2 : 1;
    dv.status = status;
    dv.source_address = source;
    dv.source_size = sourceSize;
    dv.type_sid = writer.sid(ap.type);
    dv.name_sid = writer.sid(ap.name);
    dv.tlv_encoding = 1;
    dv.tlv_size = static_cast<uint32_t>(tlv.size());
    std::vector<uint8_t> p;
    append_pod(p, dv);
    if (!tlv.empty()) append_bytes(p, tlv.data(), tlv.size());
    writer.write_record(TCWT_REC_DECODED_VALUE, p);
    return writer.write_blob_ex(0, tlv.size(), status, tlv, "decoded-tlv", ap.name);
}

static TCWT_BLOB_REF maybe_decode_struct(TcwtWriter& writer, const MemoryReader& mr, const EntryCapture& e, CapturedArg& ca, const ArgPrototype& ap, bool after) {
    uint64_t addr = after ? ca.rec.raw_value_after : ca.rec.raw_value_before;
    if (!addr) return {};
    std::vector<uint8_t> tlv;
    uint32_t status = 0;
    uint64_t sourceSize = 0;
    if (ap.decode_policy == TCWT_DEC_UNICODE_STRING) {
        struct US { uint16_t Length; uint16_t MaximumLength; uint64_t Buffer; } us{};
        sourceSize = sizeof(us);
        if (!mr.read_exact(addr, &us, sizeof(us))) status = GetLastError();
        tlv_u64(tlv, TLV_LENGTH, us.Length);
        tlv_u64(tlv, TLV_MAX_LENGTH, us.MaximumLength);
        tlv_u64(tlv, TLV_BUFFER, us.Buffer);
        std::wstring text = read_unicode_string(mr, addr);
        if (!text.empty()) tlv_utf8(tlv, TLV_TEXT, narrow(text));
    } else if (ap.decode_policy == TCWT_DEC_OBJECT_ATTRIBUTES) {
        struct OA { uint32_t Length; uint32_t Pad; uint64_t RootDirectory; uint64_t ObjectName; uint32_t Attributes; uint32_t Pad2; uint64_t SecurityDescriptor; uint64_t SQOS; } oa{};
        sourceSize = sizeof(oa);
        if (!mr.read_exact(addr, &oa, sizeof(oa))) status = GetLastError();
        tlv_u64(tlv, TLV_LENGTH, oa.Length);
        tlv_u64(tlv, TLV_ROOT_HANDLE, oa.RootDirectory);
        tlv_u64(tlv, TLV_OBJECT_NAME, oa.ObjectName);
        tlv_u64(tlv, TLV_ATTRIBUTES, oa.Attributes);
        std::wstring text = read_unicode_string(mr, oa.ObjectName);
        if (!text.empty()) tlv_utf8(tlv, TLV_TEXT, narrow(text));
    } else if (ap.decode_policy == TCWT_DEC_IO_STATUS_BLOCK) {
        struct IOSB { uint64_t Status; uint64_t Information; } iosb{};
        sourceSize = sizeof(iosb);
        if (!mr.read_exact(addr, &iosb, sizeof(iosb))) status = GetLastError();
        tlv_u64(tlv, TLV_STATUS, iosb.Status);
        tlv_u64(tlv, TLV_INFORMATION, iosb.Information);
    } else if (ap.decode_policy == TCWT_DEC_CLIENT_ID) {
        struct CID { uint64_t Process; uint64_t Thread; } cid{};
        sourceSize = sizeof(cid);
        if (!mr.read_exact(addr, &cid, sizeof(cid))) status = GetLastError();
        tlv_u64(tlv, TLV_UNIQUE_PROCESS, cid.Process);
        tlv_u64(tlv, TLV_UNIQUE_THREAD, cid.Thread);
    } else if (ap.type.find("MEMORY_BASIC_INFORMATION") != std::string::npos || ap.name.find("MemoryInformation") != std::string::npos) {
        MEMORY_BASIC_INFORMATION mbi{};
        sourceSize = sizeof(mbi);
        if (!mr.read_exact(addr, &mbi, sizeof(mbi))) status = GetLastError();
        tlv_u64(tlv, TLV_BASE, reinterpret_cast<uint64_t>(mbi.BaseAddress));
        tlv_u64(tlv, TLV_REGION_SIZE, mbi.RegionSize);
        tlv_u64(tlv, TLV_PROTECT, mbi.Protect);
        tlv_u64(tlv, TLV_STATE, mbi.State);
        tlv_u64(tlv, TLV_TYPE, mbi.Type);
    }
    if (tlv.empty()) return {};
    return write_decoded_value(writer, e.callId, ca.rec.index, after, ap, addr, sourceSize, status, tlv);
}

TCWT_CONTEXT_X64 context_from_win(const CONTEXT& c) {
    TCWT_CONTEXT_X64 x{};
    x.rax = c.Rax; x.rbx = c.Rbx; x.rcx = c.Rcx; x.rdx = c.Rdx; x.rsi = c.Rsi; x.rdi = c.Rdi; x.rbp = c.Rbp; x.rsp = c.Rsp;
    x.r8 = c.R8; x.r9 = c.R9; x.r10 = c.R10; x.r11 = c.R11; x.r12 = c.R12; x.r13 = c.R13; x.r14 = c.R14; x.r15 = c.R15;
    x.rip = c.Rip; x.eflags = c.EFlags;
    return x;
}

uint64_t arg_value_from_context_or_stack(const CONTEXT& c, const MemoryReader& mr, size_t index) {
    switch (index) {
    case 0: return c.R10;
    case 1: return c.Rdx;
    case 2: return c.R8;
    case 3: return c.R9;
    default: {
        uint64_t v = 0;
        mr.read_exact(c.Rsp + 0x28 + (index - 4) * 8, &v, sizeof(v));
        return v;
    }
    }
}

static uint16_t loc_for(size_t i) {
    switch (i) {
    case 0: return TCWT_LOC_R10;
    case 1: return TCWT_LOC_RDX;
    case 2: return TCWT_LOC_R8;
    case 3: return TCWT_LOC_R9;
    default: return TCWT_LOC_STACK;
    }
}

static uint64_t size_for_arg(const EntryCapture& e, const ArgPrototype& ap) {
    if (ap.size_from_arg >= 0 && ap.size_from_arg < 16) {
        uint64_t v = e.args[ap.size_from_arg];
        if (static_cast<size_t>(ap.size_from_arg) < e.captures.size()) {
            const std::string& t = e.captures[ap.size_from_arg].proto.type;
            if (t == "ULONG" || t == "PULONG" || t == "BOOLEAN") v &= 0xffffffffull;
        }
        if (ap.decode_policy == TCWT_DEC_BUFFER_BY_SIZE_ARG && (v >> 32) && (v & 0xffffffffull)) v &= 0xffffffffull;
        return v;
    }
    if (ap.decode_policy == TCWT_DEC_IO_STATUS_BLOCK) return 16;
    if (ap.decode_policy == TCWT_DEC_UNICODE_STRING) return 16;
    if (ap.decode_policy == TCWT_DEC_OBJECT_ATTRIBUTES) return 48;
    if (ap.decode_policy == TCWT_DEC_CLIENT_ID) return 16;
    if (ap.decode_policy == TCWT_DEC_POINTER_TO_POINTER) return 8;
    if (ap.decode_policy == TCWT_DEC_POINTER_RAW || ap.decode_policy == TCWT_DEC_STRUCT_BYTES) return 64;
    return 0;
}

static void maybe_capture_pointer(TcwtWriter& writer, const MemoryReader& mr, EntryCapture& e, CapturedArg& ca, const ArgPrototype& ap, bool after, uint64_t maxBlobBytes) {
    uint64_t addr = after ? ca.rec.raw_value_after : ca.rec.raw_value_before;
    if (after && !addr) addr = ca.rec.raw_value_before;
    uint64_t sz = size_for_arg(e, ap);
    if (after && ap.decode_policy == TCWT_DEC_BUFFER_BY_SIZE_ARG && ca.rec.direction == TCWT_ARG_OUT) {
        for (const auto& other : e.captures) {
            if (other.proto.decode_policy == TCWT_DEC_IO_STATUS_BLOCK && other.rec.raw_value_before) {
                struct IOSB { uint64_t Status; uint64_t Information; } iosb{};
                if (mr.read_exact(other.rec.raw_value_before, &iosb, sizeof(iosb)) && iosb.Information && iosb.Information < sz) sz = iosb.Information;
            }
        }
    }
    if (!maxBlobBytes || !addr || !sz || ap.decode_policy == TCWT_DEC_SCALAR || ap.decode_policy == TCWT_DEC_HANDLE) return;
    MemoryRead r = mr.read(addr, sz, maxBlobBytes);
    TCWT_BLOB_REF ref = writer.write_blob_ex(addr, r.requested, r.status, r.bytes, after ? "arg-pointee-after" : "arg-pointee-before", ap.name);
    TCWT_BLOB_REF decoded = maybe_decode_struct(writer, mr, e, ca, ap, after);
    if (after) {
        ca.rec.decode_status_after = r.status;
        ca.rec.pointee_after = ref;
        ca.rec.decoded_after = decoded;
    } else {
        ca.rec.decode_status_before = r.status;
        ca.rec.pointee_before = ref;
        ca.rec.decoded_before = decoded;
    }
}

EntryCapture capture_entry(TcwtWriter& writer, const MemoryReader& mr, const CONTEXT& c, const SyscallPrototype* proto, uint64_t stackBytes, uint64_t maxBlobBytes, uint64_t callId) {
    EntryCapture e{};
    e.callId = callId;
    e.before = context_from_win(c);
    e.qpcEnter = qpc_now();
    e.ftEnter = filetime_now();
    mr.read_exact(c.Rsp, &e.returnAddress, sizeof(e.returnAddress));
    for (size_t i = 0; i < 16; ++i) e.args[i] = arg_value_from_context_or_stack(c, mr, i);
    if (stackBytes) {
        auto r = mr.read(c.Rsp, stackBytes, stackBytes);
        e.stackBefore = writer.write_blob_ex(c.Rsp, r.requested, r.status, r.bytes, "stack-before", "RSP");
    }
    size_t count = proto ? proto->args.size() : 4;
    e.captures.resize(count);
    for (size_t i = 0; i < count; ++i) {
        ArgPrototype ap{};
        if (proto && i < proto->args.size()) ap = proto->args[i];
        else { ap.name = "arg" + std::to_string(i); ap.type = "uint64"; ap.value_kind = TCWT_VAL_U64; }
        auto& ca = e.captures[i];
        ca.proto = ap;
        ca.rec.index = static_cast<uint16_t>(i);
        ca.rec.direction = ap.direction;
        ca.rec.location = loc_for(i);
        ca.rec.value_kind = ap.value_kind;
        ca.rec.name_sid = writer.sid(ap.name);
        ca.rec.type_sid = writer.sid(ap.type);
        ca.rec.raw_value_before = e.args[i];
        ca.rec.raw_value_after = e.args[i];
        if (ap.direction == TCWT_ARG_IN || ap.direction == TCWT_ARG_INOUT) maybe_capture_pointer(writer, mr, e, ca, ap, false, maxBlobBytes);
    }
    return e;
}

void capture_exit(TcwtWriter& writer, const MemoryReader& mr, const CONTEXT& c, const SyscallPrototype* proto, EntryCapture& entry, uint64_t stackBytes, uint64_t maxBlobBytes) {
    if (stackBytes) {
        auto r = mr.read(c.Rsp, stackBytes, stackBytes);
        entry.stackAfter = writer.write_blob_ex(c.Rsp, r.requested, r.status, r.bytes, "stack-after", "RSP");
    }
    if (!proto) return;
    for (size_t i = 0; i < entry.captures.size() && i < proto->args.size(); ++i) {
        auto& ca = entry.captures[i];
        ca.rec.raw_value_after = arg_value_from_context_or_stack(c, mr, i);
        if (proto->args[i].decode_policy != TCWT_DEC_SCALAR && proto->args[i].decode_policy != TCWT_DEC_HANDLE && ca.rec.raw_value_before) {
            ca.rec.raw_value_after = ca.rec.raw_value_before;
        }
        if (proto->args[i].direction == TCWT_ARG_OUT || proto->args[i].direction == TCWT_ARG_INOUT) {
            maybe_capture_pointer(writer, mr, entry, ca, proto->args[i], true, maxBlobBytes);
        }
    }
}
