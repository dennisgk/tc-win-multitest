#include "tcwt_writer.h"
#include "crc32.h"
#include "util.h"
#include <windows.h>

bool TcwtWriter::open(const std::wstring& path, uint64_t flags) {
    out_.open(path, std::ios::binary | std::ios::trunc);
    if (!out_) return false;
    LARGE_INTEGER fq{};
    QueryPerformanceFrequency(&fq);
    header_.magic = TCWT_MAGIC;
    header_.major_version = 1;
    header_.minor_version = 0;
    header_.header_size = sizeof(header_);
    header_.pointer_size = 8;
    header_.endian = TCWT_ENDIAN_LITTLE;
    header_.arch = TCWT_ARCH_X64;
    header_.flags = flags;
    header_.created_filetime_utc = filetime_now();
    header_.qpc_frequency = static_cast<uint64_t>(fq.QuadPart);
    header_.record_stream_offset = sizeof(header_);
    uint64_t seed[4]{filetime_now(), qpc_now(), static_cast<uint64_t>(GetCurrentProcessId()), static_cast<uint64_t>(GetCurrentThreadId())};
    memcpy(header_.trace_uuid, seed, sizeof(header_.trace_uuid));
    out_.write(reinterpret_cast<const char*>(&header_), sizeof(header_));
    return out_.good();
}

void TcwtWriter::close(bool finalized) {
    if (!out_) return;
    write_string_table();
    std::vector<uint8_t> end;
    append_pod(end, filetime_now());
    write_record(TCWT_REC_TRACE_END, end);
    if (finalized) {
        header_.flags |= TCWT_FLAG_FINALIZED;
        header_.footer_offset = static_cast<uint64_t>(out_.tellp());
        out_.seekp(0);
        out_.write(reinterpret_cast<const char*>(&header_), sizeof(header_));
    }
    out_.close();
}

uint32_t TcwtWriter::sid(const std::string& s) {
    if (s.empty()) return 0;
    auto it = stringIds_.find(s);
    if (it != stringIds_.end()) return it->second;
    uint32_t id = static_cast<uint32_t>(strings_.size());
    strings_.push_back(s);
    stringIds_[s] = id;
    wroteStrings_ = false;
    return id;
}

uint64_t TcwtWriter::write_record(uint16_t type, const std::vector<uint8_t>& payloadIn, uint16_t flags) {
    if (!out_) return 0;
    std::vector<uint8_t> payload = payloadIn;
    while (payload.size() % 8) payload.push_back(0);
    TCWT_RECORD_HEADER h{};
    h.magic = TREC_MAGIC;
    h.type = type;
    h.flags = flags;
    h.header_size = sizeof(h);
    h.payload_size = static_cast<uint32_t>(payload.size());
    h.sequence_id = ++seq_;
    h.qpc_timestamp = qpc_now();
    h.payload_crc32c = tcwt_crc32_fallback(payload.data(), payload.size());
    h.header_crc32c = 0;
    h.header_crc32c = tcwt_crc32_fallback(&h, sizeof(h));
    out_.write(reinterpret_cast<const char*>(&h), sizeof(h));
    if (!payload.empty()) out_.write(reinterpret_cast<const char*>(payload.data()), payload.size());
    return h.sequence_id;
}

TCWT_BLOB_REF TcwtWriter::write_blob(uint64_t source, uint64_t requested, uint32_t status, const std::vector<uint8_t>& bytes) {
    return write_blob_ex(source, requested, status, bytes, "", "");
}

TCWT_BLOB_REF TcwtWriter::write_blob_ex(uint64_t source, uint64_t requested, uint32_t status, const std::vector<uint8_t>& bytes, const std::string& reason, const std::string& sourceLabel) {
    TCWT_BLOB_REF ref{};
    ref.offset = 0;
    ref.size = suppressBlobContents_ ? 0 : bytes.size();
    ref.encoding = 0;
    ref.flags = (status == 0 ? 0u : 1u) | (suppressBlobContents_ ? 4u : 0u);
    std::string key;
    if (!bytes.empty()) {
        key.append(reinterpret_cast<const char*>(bytes.data()), reinterpret_cast<const char*>(bytes.data()) + bytes.size());
    }
    key.append(reinterpret_cast<const char*>(&source), reinterpret_cast<const char*>(&source) + sizeof(source));
    key.append(reinterpret_cast<const char*>(&requested), reinterpret_cast<const char*>(&requested) + sizeof(requested));
    key.append(reinterpret_cast<const char*>(&status), reinterpret_cast<const char*>(&status) + sizeof(status));
    auto dup = blobByHash_.find(key);
    if (dup != blobByHash_.end()) {
        TCWT_BLOB_REF d = dup->second;
        d.flags |= 2u;
        return d;
    }
    ref.blob_id = nextBlob_++;
    TCWT_MEMORY_BLOB b{};
    b.blob_id = ref.blob_id;
    b.source_address = source;
    b.captured_size = suppressBlobContents_ ? 0 : bytes.size();
    b.requested_size = requested;
    b.read_status = status;
    b.compression = 0;
    std::vector<uint8_t> p;
    append_pod(p, b);
    append_pod(p, sid(reason));
    append_pod(p, sid(sourceLabel));
    if (!suppressBlobContents_ && !bytes.empty()) append_bytes(p, bytes.data(), bytes.size());
    write_record(TCWT_REC_MEMORY_BLOB, p);
    blobByHash_[key] = ref;
    return ref;
}

void TcwtWriter::write_text_record(uint16_t type, const std::string& message) {
    std::vector<uint8_t> p;
    append_u32_string(p, message);
    write_record(type, p);
}

void TcwtWriter::write_string_table() {
    if (wroteStrings_) return;
    std::vector<uint8_t> p;
    uint32_t count = static_cast<uint32_t>(strings_.size());
    append_pod(p, count);
    for (uint32_t i = 0; i < count; ++i) {
        append_pod(p, i);
        append_u32_string(p, strings_[i]);
    }
    write_record(TCWT_REC_STRING_TABLE, p);
    wroteStrings_ = true;
}
