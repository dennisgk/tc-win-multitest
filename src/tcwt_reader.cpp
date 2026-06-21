#include "tcwt_reader.h"
#include "crc32.h"
#include "syscall_filter.h"
#include "util.h"
#include <cstdio>
#include <iostream>
#include <map>
#include <set>
#include <unordered_set>

static uint32_t read_u32(const uint8_t*& p, const uint8_t* e) {
    if (p + 4 > e) return 0;
    uint32_t v;
    memcpy(&v, p, 4);
    p += 4;
    return v;
}

bool TcwtReader::open(const std::wstring& path, std::string* error) {
    _wfopen_s(&f_, path.c_str(), L"rb");
    if (!f_) { if (error) *error = "open failed"; return false; }
    if (fread(&header_, 1, sizeof(header_), f_) != sizeof(header_)) { if (error) *error = "short header"; return false; }
    if (header_.magic != TCWT_MAGIC || header_.major_version != 1 || header_.pointer_size != 8) {
        if (error) *error = "bad TCWT header";
        return false;
    }
    pos_ = header_.record_stream_offset;
    _fseeki64(f_, static_cast<__int64>(pos_), SEEK_SET);
    return true;
}

bool TcwtReader::next(ReadRecord& rec, std::string* error) {
    if (!f_) return false;
    rec = {};
    rec.offset = pos_;
    TCWT_RECORD_HEADER h{};
    size_t got = fread(&h, 1, sizeof(h), f_);
    if (got == 0) return false;
    if (got != sizeof(h)) { if (error) *error = "short record header"; return false; }
    if (h.magic != TREC_MAGIC || h.header_size != sizeof(TCWT_RECORD_HEADER) || (h.payload_size % 8) != 0) {
        if (error) *error = "bad record envelope";
        return false;
    }
    TCWT_RECORD_HEADER z = h;
    uint32_t saved = z.header_crc32c;
    z.header_crc32c = 0;
    if (tcwt_crc32_fallback(&z, sizeof(z)) != saved) { if (error) *error = "header crc mismatch"; return false; }
    rec.payload.resize(h.payload_size);
    if (h.payload_size && fread(rec.payload.data(), 1, h.payload_size, f_) != h.payload_size) {
        if (error) *error = "short payload";
        return false;
    }
    if (tcwt_crc32_fallback(rec.payload.data(), rec.payload.size()) != h.payload_crc32c) {
        if (error) *error = "payload crc mismatch";
        return false;
    }
    rec.header = h;
    pos_ += sizeof(h) + h.payload_size;
    absorb_strings(rec);
    return true;
}

void TcwtReader::absorb_strings(const ReadRecord& rec) {
    if (rec.header.type != TCWT_REC_STRING_TABLE) return;
    const uint8_t* p = rec.payload.data();
    const uint8_t* e = p + rec.payload.size();
    uint32_t count = read_u32(p, e);
    for (uint32_t i = 0; i < count && p < e; ++i) {
        uint32_t id = read_u32(p, e);
        uint32_t len = read_u32(p, e);
        if (p + len > e) break;
        strings_[id] = std::string(reinterpret_cast<const char*>(p), reinterpret_cast<const char*>(p + len));
        p += len;
    }
}

ValidateResult validate_trace(const std::wstring& path) {
    ValidateResult r{};
    TcwtReader rd;
    std::string err;
    if (!rd.open(path, &err)) { r.error = err; return r; }
    std::vector<ReadRecord> records;
    ReadRecord rec;
    while (rd.next(rec, &err)) {
        records.push_back(rec);
        ++r.count;
    }
    if (!err.empty()) {
        r.first_error_offset = rec.offset;
        r.error = err;
        return r;
    }
    std::unordered_set<uint32_t> prototypes;
    std::unordered_set<uint64_t> sites, blobs, objects, paths, handleObjects;
    for (const auto& rr : records) {
        if (rr.header.type == TCWT_REC_MEMORY_BLOB && rr.payload.size() >= sizeof(TCWT_MEMORY_BLOB)) {
            blobs.insert(reinterpret_cast<const TCWT_MEMORY_BLOB*>(rr.payload.data())->blob_id);
        } else if (rr.header.type == TCWT_REC_SYSCALL_SITE && rr.payload.size() >= sizeof(TCWT_SYSCALL_SITE)) {
            sites.insert(reinterpret_cast<const TCWT_SYSCALL_SITE*>(rr.payload.data())->site_id);
        } else if (rr.header.type == TCWT_REC_SYSCALL_PROTOTYPE && rr.payload.size() >= sizeof(TCWT_SYSCALL_PROTOTYPE)) {
            prototypes.insert(reinterpret_cast<const TCWT_SYSCALL_PROTOTYPE*>(rr.payload.data())->prototype_id);
        } else if (rr.header.type == TCWT_REC_OBJECT_OBSERVED && rr.payload.size() >= sizeof(TCWT_OBJECT_OBSERVED)) {
            objects.insert(reinterpret_cast<const TCWT_OBJECT_OBSERVED*>(rr.payload.data())->object_id);
        } else if (rr.header.type == TCWT_REC_HANDLE_OBSERVED && rr.payload.size() >= sizeof(TCWT_HANDLE_OBSERVED)) {
            const auto* h = reinterpret_cast<const TCWT_HANDLE_OBSERVED*>(rr.payload.data());
            objects.insert(h->object_id);
            handleObjects.insert(h->object_id);
        } else if (rr.header.type == TCWT_REC_PATH_OBSERVED && rr.payload.size() >= sizeof(TCWT_PATH_OBSERVED)) {
            paths.insert(reinterpret_cast<const TCWT_PATH_OBSERVED*>(rr.payload.data())->path_id);
        }
    }
    auto sid_ok = [&](uint32_t sid) { return sid == 0 || rd.strings().count(sid) != 0; };
    auto blob_ok = [&](const TCWT_BLOB_REF& b) { return b.blob_id == 0 || blobs.count(b.blob_id) != 0; };
    auto fail = [&](const ReadRecord& rr, const std::string& msg) {
        r.first_error_offset = rr.offset;
        r.error = msg;
        return r;
    };
    for (const auto& rr : records) {
        if (rr.header.type == TCWT_REC_SYSCALL_SITE && rr.payload.size() >= sizeof(TCWT_SYSCALL_SITE)) {
            const auto* x = reinterpret_cast<const TCWT_SYSCALL_SITE*>(rr.payload.data());
            if (!sid_ok(x->name_sid)) return fail(rr, "syscall site references missing string id");
        } else if (rr.header.type == TCWT_REC_SYSCALL_PROTOTYPE && rr.payload.size() >= sizeof(TCWT_SYSCALL_PROTOTYPE)) {
            const auto* x = reinterpret_cast<const TCWT_SYSCALL_PROTOTYPE*>(rr.payload.data());
            if (!sid_ok(x->name_sid) || !sid_ok(x->return_type_sid)) return fail(rr, "prototype references missing string id");
            const uint8_t* p = rr.payload.data() + sizeof(TCWT_SYSCALL_PROTOTYPE);
            for (uint32_t i = 0; i < x->arg_count && p + sizeof(TCWT_ARG_PROTOTYPE) <= rr.payload.data() + rr.payload.size(); ++i, p += sizeof(TCWT_ARG_PROTOTYPE)) {
                const auto* a = reinterpret_cast<const TCWT_ARG_PROTOTYPE*>(p);
                if (!sid_ok(a->name_sid) || !sid_ok(a->type_sid) || !sid_ok(a->semantic_sid)) return fail(rr, "prototype arg references missing string id");
            }
        } else if (rr.header.type == TCWT_REC_SYSCALL_COMPLETE && rr.payload.size() >= sizeof(TCWT_SYSCALL_COMPLETE)) {
            const auto* x = reinterpret_cast<const TCWT_SYSCALL_COMPLETE*>(rr.payload.data());
            if (!sid_ok(x->syscall_name_sid)) return fail(rr, "syscall references missing string id");
            if (x->site_id && !sites.count(x->site_id)) return fail(rr, "syscall references unknown site id");
            if (x->prototype_id && !prototypes.count(x->prototype_id)) return fail(rr, "syscall references unknown prototype id");
            if (!blob_ok(x->stack_before) || !blob_ok(x->stack_after)) return fail(rr, "syscall references unknown stack blob id");
            const uint8_t* p = rr.payload.data() + sizeof(TCWT_SYSCALL_COMPLETE);
            for (uint32_t i = 0; i < x->arg_count && p + sizeof(TCWT_ARG_CAPTURE) <= rr.payload.data() + rr.payload.size(); ++i, p += sizeof(TCWT_ARG_CAPTURE)) {
                const auto* a = reinterpret_cast<const TCWT_ARG_CAPTURE*>(p);
                if (!sid_ok(a->name_sid) || !sid_ok(a->type_sid)) return fail(rr, "arg capture references missing string id");
                if (!blob_ok(a->decoded_before) || !blob_ok(a->decoded_after) || !blob_ok(a->pointee_before) || !blob_ok(a->pointee_after)) return fail(rr, "arg capture references unknown blob id");
            }
        } else if (rr.header.type == TCWT_REC_OBJECT_RELATION && rr.payload.size() >= sizeof(TCWT_OBJECT_RELATION)) {
            const auto* x = reinterpret_cast<const TCWT_OBJECT_RELATION*>(rr.payload.data());
            if (!sid_ok(x->relation_type_sid) || !sid_ok(x->source_sid)) return fail(rr, "object relation references missing string id");
        } else if (rr.header.type == TCWT_REC_PATH_TRANSLATION && rr.payload.size() >= sizeof(TCWT_PATH_TRANSLATION)) {
            const auto* x = reinterpret_cast<const TCWT_PATH_TRANSLATION*>(rr.payload.data());
            if (x->path_id && !paths.count(x->path_id)) return fail(rr, "path translation references unknown path id");
            if (!sid_ok(x->nt_path_sid) || !sid_ok(x->dos_path_sid) || !sid_ok(x->device_path_sid) || !sid_ok(x->normalized_replay_path_sid) || !sid_ok(x->source_sid)) return fail(rr, "path translation references missing string id");
        } else if (rr.header.type == TCWT_REC_MEMORY_BLOB && rr.payload.size() >= sizeof(TCWT_MEMORY_BLOB) + 8) {
            uint32_t reason = 0, source = 0;
            memcpy(&reason, rr.payload.data() + sizeof(TCWT_MEMORY_BLOB), sizeof(reason));
            memcpy(&source, rr.payload.data() + sizeof(TCWT_MEMORY_BLOB) + 4, sizeof(source));
            if (!sid_ok(reason) || !sid_ok(source)) return fail(rr, "memory blob references missing string id");
        }
    }
    r.valid = true;
    return r;
}

static std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '\\' || c == '"') { out.push_back('\\'); out.push_back(c); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out.push_back(c);
    }
    return out;
}

int inspect_trace(const std::wstring& path, uint64_t limit, const std::wstring& syscallSpec, bool json, bool verbose, bool replayReadiness, bool objectsOpt, bool pathsOpt, bool handlesOpt, bool gapsOpt, bool blobsOpt, uint32_t threadFilter) {
    TcwtReader rd;
    std::string err;
    if (!rd.open(path, &err)) { std::cerr << "inspect: " << err << "\n"; return 2; }
    SyscallFilter filter;
    std::wstring filterErr;
    if (!filter.parse(syscallSpec, filterErr)) {
        std::wcerr << L"inspect: " << filterErr << L"\n";
        return 2;
    }
    std::vector<ReadRecord> records;
    ReadRecord rec;
    while (rd.next(rec, &err)) records.push_back(rec);
    if (!err.empty()) std::cerr << "stopped at first invalid record: " << err << "\n";
    std::map<uint32_t, uint64_t> counts;
    std::map<std::string, uint64_t> gapBySubsystem;
    struct ObjectSummary { uint64_t id = 0; std::string type, semantic, name; uint64_t handle = 0; uint64_t opens = 0, closes = 0; };
    struct PathSummary { uint64_t id = 0; std::string nt, dos, device, replay, semantic; };
    std::map<uint64_t, ObjectSummary> objectSummary;
    std::map<uint64_t, PathSummary> pathSummary;
    std::map<std::string, uint64_t> gapBySyscall;
    std::map<std::string, uint64_t> blobByReason;
    uint64_t blobCount = 0, blobBytes = 0, openHandles = 0, closedHandles = 0;
    uint64_t shown = 0;
    auto sstr = [&](uint32_t sid) -> std::string {
        auto it = rd.strings().find(sid);
        return it == rd.strings().end() ? "" : it->second;
    };
    if (!json) {
        std::cout << "TCWT v" << rd.header().major_version << "." << rd.header().minor_version
                  << " records=" << records.size() << " qpc_frequency=" << rd.header().qpc_frequency << "\n";
    }
    for (const auto& rr : records) {
        if (rr.header.type == TCWT_REC_SYSCALL_COMPLETE && rr.payload.size() >= sizeof(TCWT_SYSCALL_COMPLETE)) {
            const auto* sc = reinterpret_cast<const TCWT_SYSCALL_COMPLETE*>(rr.payload.data());
            if (threadFilter && sc->tid != threadFilter) continue;
            auto it = rd.strings().find(sc->syscall_name_sid);
            std::string name = it == rd.strings().end() ? ("#" + std::to_string(sc->syscall_number)) : it->second;
            if (!filter.accepts(sc->syscall_number, name)) continue;
            counts[sc->syscall_number]++;
            if (shown < limit) {
                if (json) {
                    std::cout << "{\"type\":\"syscall\",\"tid\":" << sc->tid << ",\"number\":" << sc->syscall_number
                              << ",\"name\":\"" << json_escape(name) << "\",\"rax\":" << sc->raw_rax_return
                              << ",\"arg_count\":" << sc->arg_count << ",\"qpc_enter\":" << sc->qpc_enter
                              << ",\"qpc_exit\":" << sc->qpc_exit << "}\n";
                } else {
                    std::cout << "syscall tid=" << sc->tid << " " << name << "(" << sc->syscall_number
                              << ") rax=" << hex64(sc->raw_rax_return) << " site=" << hex64(sc->site_id)
                              << " args=" << sc->arg_count << "\n";
                    if (verbose) {
                        const uint8_t* p = rr.payload.data() + sizeof(TCWT_SYSCALL_COMPLETE);
                        for (uint32_t i = 0; i < sc->arg_count && p + sizeof(TCWT_ARG_CAPTURE) <= rr.payload.data() + rr.payload.size(); ++i) {
                            const auto* a = reinterpret_cast<const TCWT_ARG_CAPTURE*>(p);
                            auto ni = rd.strings().find(a->name_sid);
                            auto ti = rd.strings().find(a->type_sid);
                            std::cout << "  arg" << a->index << " " << (ni == rd.strings().end() ? "" : ni->second)
                                      << " type=" << (ti == rd.strings().end() ? "" : ti->second)
                                      << " before=" << hex64(a->raw_value_before)
                                      << " after=" << hex64(a->raw_value_after)
                                      << " blob_before=" << a->pointee_before.blob_id
                                      << " blob_after=" << a->pointee_after.blob_id << "\n";
                            p += sizeof(TCWT_ARG_CAPTURE);
                        }
                    }
                }
                ++shown;
            }
        } else if (!json && rr.header.type == TCWT_REC_MODULE_LOAD && !(objectsOpt || pathsOpt || handlesOpt || gapsOpt || blobsOpt)) {
            uint32_t sid = 0;
            if (rr.payload.size() >= 28) memcpy(&sid, rr.payload.data() + 24, sizeof(sid));
            auto it = rd.strings().find(sid);
            std::cout << "module record offset=" << rr.offset;
            if (it != rd.strings().end()) std::cout << " path=" << it->second;
            std::cout << "\n";
        } else if (rr.header.type == TCWT_REC_MEMORY_BLOB && rr.payload.size() >= sizeof(TCWT_MEMORY_BLOB)) {
            const auto* b = reinterpret_cast<const TCWT_MEMORY_BLOB*>(rr.payload.data());
            uint32_t reasonSid = 0, sourceSid = 0;
            if (rr.payload.size() >= sizeof(TCWT_MEMORY_BLOB) + 8) {
                memcpy(&reasonSid, rr.payload.data() + sizeof(TCWT_MEMORY_BLOB), sizeof(reasonSid));
                memcpy(&sourceSid, rr.payload.data() + sizeof(TCWT_MEMORY_BLOB) + 4, sizeof(sourceSid));
            }
            ++blobCount;
            blobBytes += b->captured_size;
            blobByReason[sstr(reasonSid)]++;
            if (verbose && !json) {
                auto reason = rd.strings().find(reasonSid);
                auto source = rd.strings().find(sourceSid);
                std::cout << "blob id=" << b->blob_id << " source=" << hex64(b->source_address)
                          << " captured=" << b->captured_size << " requested=" << b->requested_size
                          << " status=" << b->read_status;
                if (reason != rd.strings().end()) std::cout << " reason=" << reason->second;
                if (source != rd.strings().end()) std::cout << " source_label=" << source->second;
                std::cout << "\n";
            }
        } else if (verbose && !json && rr.header.type == TCWT_REC_MINIDUMP_BLOB) {
            std::cout << "minidump record offset=" << rr.offset << " payload=" << rr.header.payload_size << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_DECODED_VALUE && rr.payload.size() >= sizeof(TCWT_DECODED_VALUE)) {
            const auto* d = reinterpret_cast<const TCWT_DECODED_VALUE*>(rr.payload.data());
            auto name = rd.strings().find(d->name_sid);
            auto type = rd.strings().find(d->type_sid);
            std::cout << "decoded call=" << d->call_id
                      << " arg=" << d->arg_index
                      << " stage=" << d->stage
                      << " name=" << (name == rd.strings().end() ? "" : name->second)
                      << " type=" << (type == rd.strings().end() ? "" : type->second)
                      << " tlv_size=" << d->tlv_size
                      << " status=" << d->status << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_ARG_DB_SOURCE && rr.payload.size() >= sizeof(TCWT_ARG_DB_SOURCE)) {
            const auto* a = reinterpret_cast<const TCWT_ARG_DB_SOURCE*>(rr.payload.data());
            auto sourcePath = rd.strings().find(a->path_sid);
            auto fmt = rd.strings().find(a->format_sid);
            std::cout << "arg-db source=" << (sourcePath == rd.strings().end() ? "" : sourcePath->second)
                      << " format=" << (fmt == rd.strings().end() ? "" : fmt->second)
                      << " size=" << a->file_size << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_MODULE_SNAPSHOT && rr.payload.size() >= sizeof(TCWT_MODULE_SNAPSHOT)) {
            const auto* m = reinterpret_cast<const TCWT_MODULE_SNAPSHOT*>(rr.payload.data());
            std::cout << "module-snapshot call=" << m->call_id
                      << " pid=" << m->pid
                      << " modules=" << m->module_count
                      << " reason=" << sstr(m->reason_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_SYSCALL_MODULE_CONTEXT && rr.payload.size() >= sizeof(TCWT_SYSCALL_MODULE_CONTEXT)) {
            const auto* m = reinterpret_cast<const TCWT_SYSCALL_MODULE_CONTEXT*>(rr.payload.data());
            std::cout << "syscall-module-context call=" << m->call_id
                      << " entry_rip=" << hex64(m->entry_rip)
                      << " return_rip=" << hex64(m->return_rip)
                      << " entry_module=" << m->entry_module_id
                      << " return_module=" << m->return_module_id
                      << " entry_offset=" << hex64(m->entry_module_offset)
                      << " return_offset=" << hex64(m->return_module_offset) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_MEMORY_WRITE && rr.payload.size() >= sizeof(TCWT_MEMORY_WRITE)) {
            const auto* m = reinterpret_cast<const TCWT_MEMORY_WRITE*>(rr.payload.data());
            std::cout << "memory-write call=" << m->call_id
                      << " source=" << sstr(m->source_sid)
                      << " kind=" << sstr(m->kind_sid)
                      << " address=" << hex64(m->destination_address)
                      << " size=" << m->size
                      << " before_blob=" << m->before_blob_id
                      << " after_blob=" << m->after_blob_id << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_HANDLE_TABLE_SNAPSHOT && rr.payload.size() >= sizeof(TCWT_HANDLE_TABLE_SNAPSHOT)) {
            const auto* h = reinterpret_cast<const TCWT_HANDLE_TABLE_SNAPSHOT*>(rr.payload.data());
            std::cout << "handle-table-snapshot call=" << h->call_id
                      << " pid=" << h->pid
                      << " entries=" << h->handle_count << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_THREAD_TIMELINE && rr.payload.size() >= sizeof(TCWT_THREAD_TIMELINE)) {
            const auto* t = reinterpret_cast<const TCWT_THREAD_TIMELINE*>(rr.payload.data());
            std::cout << "thread-timeline event=" << t->event_id
                      << " tid=" << t->tid
                      << " call=" << t->call_id
                      << " event=" << sstr(t->event_sid)
                      << " detail=" << sstr(t->detail_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_PROCESS_STATE_SNAPSHOT && rr.payload.size() >= sizeof(TCWT_PROCESS_STATE_SNAPSHOT)) {
            const auto* p = reinterpret_cast<const TCWT_PROCESS_STATE_SNAPSHOT*>(rr.payload.data());
            std::cout << "process-state call=" << p->call_id
                      << " peb=" << hex64(p->peb_address)
                      << " teb=" << hex64(p->teb_address)
                      << " stack_base=" << hex64(p->stack_base)
                      << " stack_limit=" << hex64(p->stack_limit)
                      << " peb_blob=" << p->peb_blob_id
                      << " teb_blob=" << p->teb_blob_id << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_TRANSITION_EVENT && rr.payload.size() >= sizeof(TCWT_TRANSITION_EVENT)) {
            const auto* t = reinterpret_cast<const TCWT_TRANSITION_EVENT*>(rr.payload.data());
            std::cout << "transition event=" << t->event_id
                      << " tid=" << t->tid
                      << " call=" << t->call_id
                      << " kind=" << sstr(t->kind_sid)
                      << " detail=" << sstr(t->detail_sid)
                      << " rip=" << hex64(t->rip)
                      << " target=" << hex64(t->target) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_PRE_SYSCALL_TRACE_BEGIN && rr.payload.size() >= sizeof(TCWT_PRE_SYSCALL_TRACE_BEGIN)) {
            const auto* p = reinterpret_cast<const TCWT_PRE_SYSCALL_TRACE_BEGIN*>(rr.payload.data());
            std::cout << "pre-syscall-begin trace=" << p->trace_id
                      << " tid=" << p->tid
                      << " exe_base=" << hex64(p->exe_base)
                      << " entry=" << hex64(p->exe_entry_rip)
                      << " stack_blob=" << p->initial_stack_blob_id
                      << " reason=" << sstr(p->reason_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_PRE_SYSCALL_TRACE_STEP && rr.payload.size() >= sizeof(TCWT_PRE_SYSCALL_TRACE_STEP)) {
            const auto* p = reinterpret_cast<const TCWT_PRE_SYSCALL_TRACE_STEP*>(rr.payload.data());
            std::cout << "pre-syscall-step trace=" << p->trace_id
                      << " step=" << p->step_index
                      << " tid=" << p->tid
                      << " rip=" << hex64(p->rip_before) << "->" << hex64(p->rip_after)
                      << " module=" << p->module_id
                      << " offset=" << hex64(p->module_offset)
                      << " stack=" << p->stack_before_blob_id << "->" << p->stack_after_blob_id
                      << " event=" << sstr(p->event_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_PRE_SYSCALL_TRACE_END && rr.payload.size() >= sizeof(TCWT_PRE_SYSCALL_TRACE_END)) {
            const auto* p = reinterpret_cast<const TCWT_PRE_SYSCALL_TRACE_END*>(rr.payload.data());
            std::cout << "pre-syscall-end trace=" << p->trace_id
                      << " steps=" << p->step_count
                      << " tid=" << p->tid
                      << " first_syscall=" << sstr(p->first_syscall_name_sid)
                      << "(" << p->first_syscall_number << ")"
                      << " site=" << hex64(p->first_syscall_address)
                      << " stack_blob=" << p->final_stack_blob_id
                      << " reason=" << sstr(p->reason_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_PRE_SYSCALL_MEMORY_WRITE && rr.payload.size() >= sizeof(TCWT_PRE_SYSCALL_MEMORY_WRITE)) {
            const auto* p = reinterpret_cast<const TCWT_PRE_SYSCALL_MEMORY_WRITE*>(rr.payload.data());
            std::cout << "pre-syscall-memory-write trace=" << p->trace_id
                      << " step=" << p->step_index
                      << " address=" << hex64(p->destination_address)
                      << " size=" << p->size
                      << " blobs=" << p->before_blob_id << "->" << p->after_blob_id
                      << " kind=" << sstr(p->kind_sid)
                      << " source=" << sstr(p->source_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_TRACE_BEGIN && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_TRACE_BEGIN)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_TRACE_BEGIN*>(rr.payload.data());
            std::cout << "between-syscall-begin trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " from_call=" << p->from_call_id
                      << " from=" << sstr(p->from_syscall_name_sid) << "(" << p->from_syscall_number << ")"
                      << " return_rip=" << hex64(p->return_rip)
                      << " stack_blob=" << p->start_stack_blob_id
                      << " reason=" << sstr(p->reason_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_TRACE_STEP && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_TRACE_STEP)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_TRACE_STEP*>(rr.payload.data());
            std::cout << "between-syscall-step trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " step=" << p->step_index
                      << " rip=" << hex64(p->rip_before) << "->" << hex64(p->rip_after)
                      << " module=" << p->module_id
                      << " offset=" << hex64(p->module_offset)
                      << " stack=" << p->stack_before_blob_id << "->" << p->stack_after_blob_id
                      << " event=" << sstr(p->event_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_TRACE_END && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_TRACE_END)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_TRACE_END*>(rr.payload.data());
            std::cout << "between-syscall-end trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " steps=" << p->step_count
                      << " to=" << sstr(p->to_syscall_name_sid) << "(" << p->to_syscall_number << ")"
                      << " site=" << hex64(p->to_syscall_address)
                      << " stack_blob=" << p->final_stack_blob_id
                      << " reason=" << sstr(p->reason_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_MEMORY_WRITE && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_MEMORY_WRITE)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_MEMORY_WRITE*>(rr.payload.data());
            std::cout << "between-syscall-memory-write trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " step=" << p->step_index
                      << " address=" << hex64(p->destination_address)
                      << " size=" << p->size
                      << " blobs=" << p->before_blob_id << "->" << p->after_blob_id
                      << " kind=" << sstr(p->kind_sid)
                      << " source=" << sstr(p->source_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_MEMORY_ACCESS && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_MEMORY_ACCESS)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_MEMORY_ACCESS*>(rr.payload.data());
            std::cout << "between-syscall-memory-access trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " step=" << p->step_index
                      << " rip=" << hex64(p->rip)
                      << " ea=" << hex64(p->effective_address)
                      << " size=" << p->size
                      << " kind=" << sstr(p->access_kind_sid)
                      << " class=" << sstr(p->classification_sid)
                      << " base=" << p->base_reg
                      << " index=" << p->index_reg
                      << " disp=" << p->displacement
                      << " blobs=" << p->before_blob_id << "->" << p->after_blob_id
                      << " insn_blob=" << p->instruction_blob_id << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_POINTER_BLOB && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_POINTER_BLOB)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_POINTER_BLOB*>(rr.payload.data());
            std::cout << "between-syscall-pointer-blob trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " step=" << p->step_index
                      << " ptr=" << hex64(p->pointer_value)
                      << " region=" << hex64(p->region_base) << "+" << p->region_size
                      << " blob=" << p->blob_id
                      << " source=" << sstr(p->source_sid)
                      << " class=" << sstr(p->classification_sid)
                      << " kind=" << sstr(p->access_kind_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BETWEEN_SYSCALL_LIVE_CONTEXT && rr.payload.size() >= sizeof(TCWT_BETWEEN_SYSCALL_LIVE_CONTEXT)) {
            const auto* p = reinterpret_cast<const TCWT_BETWEEN_SYSCALL_LIVE_CONTEXT*>(rr.payload.data());
            std::cout << "between-syscall-live-context trace=" << p->trace_id
                      << " boundary=" << p->boundary_index
                      << " step=" << p->step_index
                      << " stage=" << sstr(p->stage_sid)
                      << " peb=" << hex64(p->peb_address)
                      << " teb=" << hex64(p->teb_address)
                      << " params=" << hex64(p->process_parameters)
                      << " heap=" << hex64(p->process_heap)
                      << " ldr=" << hex64(p->ldr)
                      << " blobs stack/peb/teb/params/heap/ldr="
                      << p->stack_blob_id << "/" << p->peb_blob_id << "/" << p->teb_blob_id << "/"
                      << p->process_parameters_blob_id << "/" << p->process_heap_blob_id << "/" << p->ldr_blob_id << "\n";
        } else if (rr.header.type == TCWT_REC_HANDLE_OBSERVED && rr.payload.size() >= sizeof(TCWT_HANDLE_OBSERVED)) {
            const auto* h = reinterpret_cast<const TCWT_HANDLE_OBSERVED*>(rr.payload.data());
            ++openHandles;
            auto& os = objectSummary[h->object_id];
            os.id = h->object_id;
            os.handle = h->handle_value;
            os.type = sstr(h->object_type_sid);
            os.semantic = sstr(h->semantic_sid);
            os.name = sstr(h->nt_name_sid);
            ++os.opens;
            if (verbose && !json) {
                std::cout << "handle-observed object=" << h->object_id << " handle=" << hex64(h->handle_value)
                          << " type=" << os.type << " semantic=" << os.semantic << " name=" << os.name << "\n";
            }
        } else if (rr.header.type == TCWT_REC_HANDLE_CLOSED && rr.payload.size() >= sizeof(TCWT_HANDLE_CLOSED)) {
            const auto* h = reinterpret_cast<const TCWT_HANDLE_CLOSED*>(rr.payload.data());
            ++closedHandles;
            auto& os = objectSummary[h->object_id];
            os.id = h->object_id;
            os.handle = h->handle_value;
            ++os.closes;
            if (verbose && !json) {
                std::cout << "handle-closed object=" << h->object_id << " handle=" << hex64(h->handle_value) << "\n";
            }
        } else if (rr.header.type == TCWT_REC_OBJECT_OBSERVED && rr.payload.size() >= sizeof(TCWT_OBJECT_OBSERVED)) {
            const auto* o = reinterpret_cast<const TCWT_OBJECT_OBSERVED*>(rr.payload.data());
            auto& os = objectSummary[o->object_id];
            os.id = o->object_id; os.handle = o->handle_value; os.type = sstr(o->object_type_sid); os.semantic = sstr(o->semantic_sid); os.name = sstr(o->kernel_name_sid);
            if (verbose && !json) {
                std::cout << "object id=" << o->object_id << " handle=" << hex64(o->handle_value)
                          << " type=" << os.type << " semantic=" << os.semantic << " name=" << os.name << "\n";
            }
        } else if (rr.header.type == TCWT_REC_PATH_OBSERVED && rr.payload.size() >= sizeof(TCWT_PATH_OBSERVED)) {
            const auto* p = reinterpret_cast<const TCWT_PATH_OBSERVED*>(rr.payload.data());
            auto& ps = pathSummary[p->path_id];
            ps.id = p->path_id; ps.nt = sstr(p->nt_path_sid); ps.semantic = sstr(p->semantic_sid);
            if (verbose && !json) {
                std::cout << "path id=" << p->path_id
                          << " semantic=" << ps.semantic
                          << " source=" << sstr(p->source_sid)
                          << " root=" << sstr(p->root_path_sid)
                          << " nt=" << ps.nt << "\n";
            }
        } else if (rr.header.type == TCWT_REC_SEMANTIC_GAP && rr.payload.size() >= sizeof(TCWT_SEMANTIC_GAP)) {
            const auto* g = reinterpret_cast<const TCWT_SEMANTIC_GAP*>(rr.payload.data());
            gapBySyscall[sstr(g->syscall_name_sid)]++;
            if (verbose && !json) {
                std::cout << "semantic-gap syscall=" << sstr(g->syscall_name_sid)
                          << " reason=" << sstr(g->reason_sid)
                          << " required=" << sstr(g->required_model_sid) << "\n";
            }
        } else if (verbose && !json && rr.header.type == TCWT_REC_OBJECT_RELATION && rr.payload.size() >= sizeof(TCWT_OBJECT_RELATION)) {
            const auto* r = reinterpret_cast<const TCWT_OBJECT_RELATION*>(rr.payload.data());
            auto rel = rd.strings().find(r->relation_type_sid);
            auto src = rd.strings().find(r->source_sid);
            std::cout << "object-relation id=" << r->relation_id
                      << " type=" << (rel == rd.strings().end() ? "" : rel->second)
                      << " subject_object=" << r->subject_object_id
                      << " object=" << r->object_object_id
                      << " subject_handle=" << hex64(r->subject_handle_value)
                      << " object_handle=" << hex64(r->object_handle_value)
                      << " source=" << (src == rd.strings().end() ? "" : src->second) << "\n";
        } else if (rr.header.type == TCWT_REC_PATH_TRANSLATION && rr.payload.size() >= sizeof(TCWT_PATH_TRANSLATION)) {
            const auto* p = reinterpret_cast<const TCWT_PATH_TRANSLATION*>(rr.payload.data());
            auto& ps = pathSummary[p->path_id];
            ps.id = p->path_id; ps.nt = sstr(p->nt_path_sid); ps.dos = sstr(p->dos_path_sid); ps.device = sstr(p->device_path_sid); ps.replay = sstr(p->normalized_replay_path_sid);
            if (verbose && !json) {
                std::cout << "path-translation path_id=" << p->path_id
                          << " nt=" << ps.nt << " dos=" << ps.dos
                          << " device=" << ps.device << " replay=" << ps.replay << "\n";
            }
        } else if (verbose && !json && rr.header.type == TCWT_REC_ACCESS_DECISION && rr.payload.size() >= sizeof(TCWT_ACCESS_DECISION)) {
            const auto* a = reinterpret_cast<const TCWT_ACCESS_DECISION*>(rr.payload.data());
            auto sn = rd.strings().find(a->syscall_name_sid);
            auto sem = rd.strings().find(a->semantic_sid);
            std::cout << "access-decision syscall=" << (sn == rd.strings().end() ? "" : sn->second)
                      << " semantic=" << (sem == rd.strings().end() ? "" : sem->second)
                      << " handle=" << hex64(a->handle_value)
                      << " object=" << a->object_id
                      << " desired=" << hex64(a->desired_access)
                      << " granted=" << hex64(a->granted_access)
                      << " share=" << hex64(a->share_access)
                      << " disposition=" << a->create_disposition
                      << " options=" << hex64(a->create_options)
                      << " status=" << hex64(a->status) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_BREAKPOINT_STATE && rr.payload.size() >= sizeof(TCWT_BREAKPOINT_STATE)) {
            const auto* b = reinterpret_cast<const TCWT_BREAKPOINT_STATE*>(rr.payload.data());
            auto action = rd.strings().find(b->action_sid);
            std::cout << "breakpoint site=" << b->site_id
                      << " address=" << hex64(b->address)
                      << " action=" << (action == rd.strings().end() ? "" : action->second)
                      << " status=" << b->status << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_REPLAY_SYSCALL_RESULT && rr.payload.size() >= sizeof(TCWT_REPLAY_SYSCALL_RESULT)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_SYSCALL_RESULT*>(rr.payload.data());
            std::cout << "replay-result call=" << r->call_id
                      << " syscall=" << sstr(r->syscall_name_sid)
                      << " semantic=" << sstr(r->semantic_sid)
                      << " canonical=" << sstr(r->canonical_status_sid)
                      << " raw=" << hex64(r->raw_return)
                      << " output_blob=" << r->output_blob_id << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_REPLAY_HANDLE_MAP && rr.payload.size() >= sizeof(TCWT_REPLAY_HANDLE_MAP)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_HANDLE_MAP*>(rr.payload.data());
            std::cout << "replay-handle call=" << r->call_id
                      << " handle=" << hex64(r->handle_value)
                      << " object=" << r->object_id
                      << " type=" << sstr(r->object_type_sid)
                      << " semantic=" << sstr(r->semantic_sid) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_REPLAY_MEMORY_EFFECT && rr.payload.size() >= sizeof(TCWT_REPLAY_MEMORY_EFFECT)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_MEMORY_EFFECT*>(rr.payload.data());
            std::cout << "replay-memory call=" << r->call_id
                      << " syscall=" << sstr(r->syscall_name_sid)
                      << " effect=" << sstr(r->effect_sid)
                      << " base=" << hex64(r->base_address)
                      << " size=" << r->size
                      << " old_protect=" << hex64(r->old_protect)
                      << " new_protect=" << hex64(r->new_protect)
                      << " status=" << hex64(r->status) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_REPLAY_FILE_EFFECT && rr.payload.size() >= sizeof(TCWT_REPLAY_FILE_EFFECT)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_FILE_EFFECT*>(rr.payload.data());
            std::cout << "replay-file call=" << r->call_id
                      << " syscall=" << sstr(r->syscall_name_sid)
                      << " effect=" << sstr(r->effect_sid)
                      << " handle=" << hex64(r->handle_value)
                      << " object=" << r->object_id
                      << " offset=" << r->offset
                      << " size=" << r->size
                      << " blob=" << r->blob_id
                      << " status=" << hex64(r->status) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_REPLAY_REGISTRY_EFFECT && rr.payload.size() >= sizeof(TCWT_REPLAY_REGISTRY_EFFECT)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_REGISTRY_EFFECT*>(rr.payload.data());
            std::cout << "replay-registry call=" << r->call_id
                      << " syscall=" << sstr(r->syscall_name_sid)
                      << " effect=" << sstr(r->effect_sid)
                      << " handle=" << hex64(r->handle_value)
                      << " object=" << r->object_id
                      << " value=" << sstr(r->value_name_sid)
                      << " data_blob=" << r->data_blob_id
                      << " status=" << hex64(r->status) << "\n";
        } else if (verbose && !json && rr.header.type == TCWT_REC_REPLAY_WAIT_EFFECT && rr.payload.size() >= sizeof(TCWT_REPLAY_WAIT_EFFECT)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_WAIT_EFFECT*>(rr.payload.data());
            std::cout << "replay-wait call=" << r->call_id
                      << " syscall=" << sstr(r->syscall_name_sid)
                      << " effect=" << sstr(r->effect_sid)
                      << " handle=" << hex64(r->handle_value)
                      << " object=" << r->object_id
                      << " timeout_ptr=" << hex64(r->timeout_ptr)
                      << " status=" << hex64(r->status) << "\n";
        } else if ((verbose || replayReadiness) && !json && rr.header.type == TCWT_REC_MODEL_REQUIRED && rr.payload.size() >= sizeof(TCWT_MODEL_REQUIRED)) {
            const auto* r = reinterpret_cast<const TCWT_MODEL_REQUIRED*>(rr.payload.data());
            std::string sub = sstr(r->subsystem_sid);
            gapBySubsystem[sub]++;
            std::cout << "model-required call=" << r->call_id
                      << " subsystem=" << sub
                      << " syscall=" << sstr(r->syscall_name_sid)
                      << " readiness=" << sstr(r->readiness_sid)
                      << " required=" << sstr(r->required_model_sid)
                      << " reason=" << sstr(r->reason_sid) << "\n";
        } else if ((verbose || replayReadiness) && !json && rr.header.type == TCWT_REC_REPLAY_READINESS && rr.payload.size() >= sizeof(TCWT_REPLAY_READINESS)) {
            const auto* r = reinterpret_cast<const TCWT_REPLAY_READINESS*>(rr.payload.data());
            std::cout << "replay-readiness subsystem=" << sstr(r->subsystem_sid)
                      << " status=" << sstr(r->readiness_sid)
                      << " supported=" << r->supported_count
                      << " gaps=" << r->gap_count
                      << " syscalls=" << r->syscall_count << "\n";
        }
    }
    if (!json) {
        if (objectsOpt) {
            std::cout << "objects:\n";
            uint64_t shownObjects = 0;
            for (const auto& [id, o] : objectSummary) {
                if (shownObjects++ >= limit) break;
                std::cout << "  object=" << id << " handle=" << hex64(o.handle)
                          << " type=" << o.type << " semantic=" << o.semantic
                          << " opens=" << o.opens << " closes=" << o.closes
                          << " name=" << o.name << "\n";
            }
        }
        if (pathsOpt) {
            std::cout << "paths:\n";
            uint64_t shownPaths = 0;
            for (const auto& [id, p] : pathSummary) {
                if (shownPaths++ >= limit) break;
                std::cout << "  path=" << id << " semantic=" << p.semantic
                          << " nt=" << p.nt << " dos=" << p.dos
                          << " device=" << p.device << " replay=" << p.replay << "\n";
            }
        }
        if (handlesOpt) {
            std::cout << "handles: observed=" << openHandles << " closed=" << closedHandles
                      << " still-open-estimate=" << (openHandles > closedHandles ? openHandles - closedHandles : 0) << "\n";
        }
        if (gapsOpt) {
            std::cout << "semantic gaps by syscall:\n";
            for (const auto& [name, n] : gapBySyscall) std::cout << "  " << name << " = " << n << "\n";
        }
        if (blobsOpt) {
            std::cout << "blobs: count=" << blobCount << " captured_bytes=" << blobBytes << "\n";
            for (const auto& [reason, n] : blobByReason) std::cout << "  " << (reason.empty() ? "<none>" : reason) << " = " << n << "\n";
        }
        std::cout << "syscall counts:\n";
        for (auto [num, n] : counts) std::cout << "  #" << num << " = " << n << "\n";
        if (replayReadiness && !gapBySubsystem.empty()) {
            std::cout << "semantic gaps by subsystem:\n";
            for (const auto& [sub, n] : gapBySubsystem) std::cout << "  " << sub << " = " << n << "\n";
        }
    }
    return err.empty() ? 0 : 1;
}
