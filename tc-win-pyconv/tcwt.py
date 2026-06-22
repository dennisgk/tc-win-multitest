from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import struct
from typing import Any

from schema import RECORD_TYPES, TCWT_MAGIC, TREC_MAGIC

FILE_HEADER = struct.Struct("<IHHHHHHQQQQQ16s64s")
RECORD_HEADER = struct.Struct("<IHHIIQQII")
BLOB_REF = struct.Struct("<QQQII32s")
CONTEXT_X64 = struct.Struct("<18Q")

SYSCALL_COMPLETE_PREFIX = struct.Struct("<QIIQQQQHHHHIIIIQQQQQQQQQ")
ARG_CAPTURE_PREFIX = struct.Struct("<HHHHIIQQII")
MEMORY_BLOB = struct.Struct("<QQQQIIIII32s")
MODULE_BASE = struct.Struct("<QQIII")
SYSCALL_SITE = struct.Struct("<QQQQIIHHHH16s")
HANDLE_OBSERVED = struct.Struct("<QQIIQIIIIIIII")
HANDLE_CLOSED = struct.Struct("<QQQII")
OBJECT_OBSERVED = struct.Struct("<HHIQQIIQIIIIIIQ")
PATH_OBSERVED = struct.Struct("<HHIQQIIIIIII")
PATH_TRANSLATION = struct.Struct("<HHIQIIIII I".replace(" ", ""))
SEMANTIC_GAP = struct.Struct("<HHIQIIIIQ")
REPLAY_SYSCALL_RESULT = struct.Struct("<HHIQIIIIQQQ")
REPLAY_HANDLE_MAP = struct.Struct("<HHIQIIQQII")
REPLAY_MEMORY_EFFECT = struct.Struct("<HHIQIIIIQQIIQ")
REPLAY_FILE_EFFECT = struct.Struct("<HHIQIIIIQQQQQ")
REPLAY_REGISTRY_EFFECT = struct.Struct("<HHIQIIIIQQIQQ")
REPLAY_WAIT_EFFECT = struct.Struct("<HHIQIIIIQQQQ")
MODEL_REQUIRED = struct.Struct("<HHIQIIIIII")
REPLAY_READINESS = struct.Struct("<HHIIIIIII")
MODULE_SNAPSHOT = struct.Struct("<HHIQIIII")
MODULE_SNAPSHOT_ENTRY = struct.Struct("<QQQQQII")
SYSCALL_MODULE_CONTEXT = struct.Struct("<HHIQIIQQQQQQQQII")
MEMORY_WRITE = struct.Struct("<HHIQIIQQQQIIII")
HANDLE_TABLE_SNAPSHOT = struct.Struct("<HHIQIIII")
HANDLE_TABLE_ENTRY = struct.Struct("<QQIIQ")
THREAD_TIMELINE = struct.Struct("<HHIQQIIQQII")
PROCESS_STATE_SNAPSHOT = struct.Struct("<HHIQIIQQQQQQII")
TRANSITION_EVENT = struct.Struct("<HHIQQIIQQIIQQ")
PRE_SYSCALL_TRACE_BEGIN = struct.Struct("<HHIQIIQQQQQII18Q")
PRE_SYSCALL_TRACE_STEP = struct.Struct("<HHIQQIIQQQQQQQQII18Q18Q")
PRE_SYSCALL_TRACE_END = struct.Struct("<HHIQQIIQQQQIIIIQ18Q")
PRE_SYSCALL_MEMORY_WRITE = struct.Struct("<HHIQQIIQQQQII")
BETWEEN_SYSCALL_TRACE_BEGIN = struct.Struct("<HHIQQQQIIIIQQQQII18Q")
BETWEEN_SYSCALL_TRACE_STEP = struct.Struct("<HHIQQQIIQQQQQQQQII18Q18Q")
BETWEEN_SYSCALL_TRACE_END = struct.Struct("<HHIQQQQQQQIIIIQQQII18Q")
BETWEEN_SYSCALL_MEMORY_WRITE = struct.Struct("<HHIQQQIIQQQQII")
BETWEEN_SYSCALL_MEMORY_ACCESS = struct.Struct("<HHIQQQIIQQQQQIIiiiqQQ")
BETWEEN_SYSCALL_POINTER_BLOB = struct.Struct("<HHIQQQIIQQQQIIII")
BETWEEN_SYSCALL_LIVE_CONTEXT = struct.Struct("<HHIQQQIIIIQQQQQQQQQQQ")
DECISION_CALL_STACK = struct.Struct("<HHIQQQIIIIQQQQQQII")
DECISION_BRANCH = struct.Struct("<HHIQQQiIIQQQQQQII")
DECISION_RIP_WINDOW = struct.Struct("<HHIQQQiIIIQQQQ")
HEAP_SNAPSHOT_FIELD = struct.Struct("<HHIQQIIIIQQQQQII")
HEAP_FIELD_EVENT = struct.Struct("<HHIQQIIQQQQQQQQ")
HEAP_WRITE_EVENT = struct.Struct("<HHIQQIIQQQQQQQIIQ")
OBJECT_INSTANCE = struct.Struct("<HHIQQIIIIQQQQQQQQQ")
OBJECT_FIELD_EVENT = struct.Struct("<HHIQQQIIQQQQQQQ")
HANDLE_STATE = struct.Struct("<HHIQIIQQIIIIQQ")
HANDLE_EVENT = struct.Struct("<HHIQQIIQIIQQ")
LOADER_STATE = struct.Struct("<HHIQIIQQQQIIQ")
LOADER_WRITE_EVENT = struct.Struct("<HHIQQIIIIQQQQQQQQ")
HELPER_CHAIN = struct.Struct("<HHIQQQIIIIQQQ")
HELPER_ALLOC_CONTEXT = struct.Struct("<HHIQQIIQQQIIQQQQ")
POINTER_SEMANTIC = struct.Struct("<HHIQQIIIIQQQQQQQ")
BARRIER_FOCUS_LINK = struct.Struct("<HHIQQIIIIIIQQQQQQQQ")
RECOGNIZED_STRUCTURE = struct.Struct("<HHIQQIIIIQQQ")
WRITE_PROVENANCE = struct.Struct("<HHIQQIIQQQQQQQIIQ")
DECISION_HOTSPOT = struct.Struct("<HHIQIIIIQQQQQ")


@dataclass
class Record:
    offset: int
    magic: int
    type: int
    flags: int
    header_size: int
    payload_size: int
    sequence_id: int
    qpc_timestamp: int
    payload_crc32c: int
    header_crc32c: int
    payload: bytes

    @property
    def type_name(self) -> str:
        return RECORD_TYPES.get(self.type, f"UNKNOWN_0x{self.type:04x}")


@dataclass
class TcwtTrace:
    path: Path
    header: dict[str, Any]
    records: list[Record]
    strings: dict[int, str] = field(default_factory=dict)

    def s(self, sid: int) -> str:
        return self.strings.get(sid, "")


def _read_u32(payload: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(payload):
        return 0, pos
    return struct.unpack_from("<I", payload, pos)[0], pos + 4


def _parse_strings(records: list[Record]) -> dict[int, str]:
    strings: dict[int, str] = {}
    for rec in records:
        if rec.type != 0x0003:
            continue
        pos = 0
        count, pos = _read_u32(rec.payload, pos)
        for _ in range(count):
            sid, pos = _read_u32(rec.payload, pos)
            size, pos = _read_u32(rec.payload, pos)
            if pos + size > len(rec.payload):
                break
            strings[sid] = rec.payload[pos:pos + size].decode("utf-8", errors="replace")
            pos += size
    return strings


def read_trace(path: str | Path) -> TcwtTrace:
    path = Path(path)
    data = path.read_bytes()
    if len(data) < FILE_HEADER.size:
        raise ValueError("short TCWT file header")
    raw = FILE_HEADER.unpack_from(data, 0)
    header = {
        "magic": raw[0],
        "major_version": raw[1],
        "minor_version": raw[2],
        "header_size": raw[3],
        "pointer_size": raw[4],
        "endian": raw[5],
        "arch": raw[6],
        "flags": raw[7],
        "created_filetime_utc": raw[8],
        "qpc_frequency": raw[9],
        "record_stream_offset": raw[10],
        "footer_offset": raw[11],
        "trace_uuid": raw[12].hex(),
    }
    if header["magic"] != TCWT_MAGIC:
        raise ValueError("bad TCWT magic")
    pos = header["record_stream_offset"]
    records: list[Record] = []
    while pos + RECORD_HEADER.size <= len(data):
        offset = pos
        rh = RECORD_HEADER.unpack_from(data, pos)
        if rh[0] != TREC_MAGIC:
            break
        payload_start = pos + rh[3]
        payload_end = payload_start + rh[4]
        if payload_end > len(data):
            break
        records.append(Record(offset, *rh, data[payload_start:payload_end]))
        pos = payload_end
    trace = TcwtTrace(path=path, header=header, records=records)
    trace.strings = _parse_strings(records)
    return trace


def blob_ref_tuple(payload: bytes, pos: int) -> tuple[dict[str, Any], int]:
    values = BLOB_REF.unpack_from(payload, pos)
    return {
        "blob_id": values[0],
        "offset": values[1],
        "size": values[2],
        "encoding": values[3],
        "flags": values[4],
    }, pos + BLOB_REF.size


def parse_module(trace: TcwtTrace, rec: Record) -> dict[str, Any] | None:
    if len(rec.payload) < MODULE_BASE.size:
        return None
    module_id, base, size, flags, path_sid = MODULE_BASE.unpack_from(rec.payload, 0)
    return {"record_type": rec.type_name, "module_id": module_id, "base": base, "size": size, "flags": flags, "path_sid": path_sid, "path": trace.s(path_sid)}


def parse_blob(trace: TcwtTrace, rec: Record, include_bytes: bool = False) -> dict[str, Any] | None:
    if len(rec.payload) < MEMORY_BLOB.size:
        return None
    v = MEMORY_BLOB.unpack_from(rec.payload, 0)
    reason_sid = source_sid = 0
    if len(rec.payload) >= MEMORY_BLOB.size + 8:
        reason_sid, source_sid = struct.unpack_from("<II", rec.payload, MEMORY_BLOB.size)
    data_offset = MEMORY_BLOB.size + 8
    row = {
        "blob_id": v[0], "source_address": v[1], "captured_size": v[2], "requested_size": v[3],
        "memory_protect": v[4], "memory_state": v[5], "memory_type": v[6],
        "read_status": v[7], "compression": v[8],
        "reason_sid": reason_sid, "reason": trace.s(reason_sid), "source_sid": source_sid, "source_label": trace.s(source_sid),
    }
    if include_bytes:
        row["data"] = rec.payload[data_offset:data_offset + v[2]]
    return row


def parse_syscall(trace: TcwtTrace, rec: Record) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    if len(rec.payload) < SYSCALL_COMPLETE_PREFIX.size:
        return None
    p = 0
    v = SYSCALL_COMPLETE_PREFIX.unpack_from(rec.payload, p)
    p += SYSCALL_COMPLETE_PREFIX.size
    before = CONTEXT_X64.unpack_from(rec.payload, p); p += CONTEXT_X64.size
    after = CONTEXT_X64.unpack_from(rec.payload, p); p += CONTEXT_X64.size
    stack_before, p = blob_ref_tuple(rec.payload, p)
    stack_after, p = blob_ref_tuple(rec.payload, p)
    row = {
        "call_id": v[0], "pid": v[1], "tid": v[2], "thread_seq": v[3],
        "global_syscall_seq": v[4], "per_thread_syscall_seq": v[5], "site_id": v[6],
        "arch": v[7], "namespace": v[8], "status_kind": v[9], "flags": v[10],
        "syscall_number": v[11], "syscall_name_sid": v[12], "syscall_name": trace.s(v[12]),
        "prototype_id": v[13], "arg_count": v[14], "qpc_enter": v[15], "qpc_exit": v[16],
        "filetime_enter_utc": v[17], "filetime_exit_utc": v[18], "rip_enter": v[19],
        "rsp_enter": v[20], "return_address": v[21], "raw_rax_return": v[22],
        "interpreted_status": v[23], "stack_before_blob": stack_before["blob_id"],
        "stack_after_blob": stack_after["blob_id"], "before_context": before, "after_context": after,
    }
    args: list[dict[str, Any]] = []
    for _ in range(row["arg_count"]):
        if p + ARG_CAPTURE_PREFIX.size + BLOB_REF.size * 4 > len(rec.payload):
            break
        av = ARG_CAPTURE_PREFIX.unpack_from(rec.payload, p)
        p += ARG_CAPTURE_PREFIX.size
        decoded_before, p = blob_ref_tuple(rec.payload, p)
        decoded_after, p = blob_ref_tuple(rec.payload, p)
        pointee_before, p = blob_ref_tuple(rec.payload, p)
        pointee_after, p = blob_ref_tuple(rec.payload, p)
        args.append({
            "call_id": row["call_id"], "index": av[0], "direction": av[1], "location": av[2],
            "value_kind": av[3], "name_sid": av[4], "name": trace.s(av[4]),
            "type_sid": av[5], "type": trace.s(av[5]), "raw_before": av[6], "raw_after": av[7],
            "decode_status_before": av[8], "decode_status_after": av[9],
            "decoded_before_blob": decoded_before["blob_id"], "decoded_after_blob": decoded_after["blob_id"],
            "pointee_before_blob": pointee_before["blob_id"], "pointee_after_blob": pointee_after["blob_id"],
        })
    return row, args


def parse_simple_struct(trace: TcwtTrace, rec: Record) -> dict[str, Any] | None:
    table = {
        0x0400: (HANDLE_OBSERVED, ["object_id", "call_id", "pid", "tid", "handle_value", "object_type_sid", "nt_name_sid", "dos_name_sid", "semantic_sid", "granted_access", "attributes", "create_options", "share_access"]),
        0x0401: (HANDLE_CLOSED, ["object_id", "call_id", "handle_value", "pid", "tid"]),
        0x0410: (OBJECT_OBSERVED, ["version", "header_size", "flags32", "object_id", "call_id", "pid", "tid", "handle_value", "object_type_sid", "kernel_name_sid", "semantic_sid", "source_sid", "granted_access", "attributes", "flags"]),
        0x0411: (PATH_OBSERVED, ["version", "header_size", "flags32", "path_id", "call_id", "pid", "tid", "nt_path_sid", "dos_path_sid", "root_path_sid", "semantic_sid", "source_sid", "flags"]),
        0x0412: (SEMANTIC_GAP, ["version", "header_size", "flags32", "call_id", "syscall_number", "syscall_name_sid", "reason_sid", "required_model_sid", "flags"]),
        0x0414: (PATH_TRANSLATION, ["version", "header_size", "flags32", "path_id", "call_id", "pid", "tid", "nt_path_sid", "dos_path_sid", "device_path_sid", "normalized_replay_path_sid", "source_sid", "flags"]),
        0x0420: (REPLAY_SYSCALL_RESULT, ["version", "header_size", "flags", "call_id", "pid", "tid", "syscall_number", "syscall_name_sid", "semantic_sid", "canonical_status_sid", "raw_return", "replay_return", "output_blob_id"]),
        0x0421: (REPLAY_HANDLE_MAP, ["version", "header_size", "flags", "call_id", "pid", "tid", "handle_value", "object_id", "object_type_sid", "semantic_sid"]),
        0x0422: (REPLAY_MEMORY_EFFECT, ["version", "header_size", "flags", "call_id", "pid", "tid", "syscall_name_sid", "effect_sid", "base_address", "size", "old_protect", "new_protect", "status"]),
        0x0423: (REPLAY_FILE_EFFECT, ["version", "header_size", "flags", "call_id", "pid", "tid", "syscall_name_sid", "effect_sid", "object_id", "handle_value", "offset", "size", "blob_id", "status"]),
        0x0424: (REPLAY_REGISTRY_EFFECT, ["version", "header_size", "flags", "call_id", "pid", "tid", "syscall_name_sid", "effect_sid", "object_id", "handle_value", "value_name_sid", "data_blob_id", "status"]),
        0x0425: (REPLAY_WAIT_EFFECT, ["version", "header_size", "flags", "call_id", "pid", "tid", "syscall_name_sid", "effect_sid", "handle_value", "object_id", "timeout_ptr", "status"]),
        0x0430: (MODEL_REQUIRED, ["version", "header_size", "flags", "call_id", "syscall_number", "syscall_name_sid", "subsystem_sid", "required_model_sid", "reason_sid", "readiness_sid"]),
        0x0431: (REPLAY_READINESS, ["version", "header_size", "flags", "subsystem_sid", "readiness_sid", "supported_count", "gap_count", "syscall_count", "reserved"]),
        0x0441: (SYSCALL_MODULE_CONTEXT, ["version", "header_size", "flags", "call_id", "pid", "tid", "entry_rip", "return_rip", "entry_module_id", "entry_module_base", "entry_module_offset", "return_module_id", "return_module_base", "return_module_offset", "entry_module_path_sid", "return_module_path_sid"]),
        0x0442: (MEMORY_WRITE, ["version", "header_size", "flags", "call_id", "pid", "tid", "destination_address", "size", "before_blob_id", "after_blob_id", "source_sid", "kind_sid", "old_protect", "new_protect"]),
        0x0444: (THREAD_TIMELINE, ["version", "header_size", "flags", "event_id", "call_id", "pid", "tid", "thread_seq", "qpc_timestamp", "filetime_utc", "event_sid", "detail_sid"]),
        0x0445: (PROCESS_STATE_SNAPSHOT, ["version", "header_size", "flags", "call_id", "pid", "tid", "peb_address", "teb_address", "stack_base", "stack_limit", "process_parameters", "peb_blob_id", "teb_blob_id", "reason_sid", "status"]),
        0x0446: (TRANSITION_EVENT, ["version", "header_size", "flags", "event_id", "call_id", "pid", "tid", "rip", "target", "kind_sid", "detail_sid", "qpc_timestamp", "filetime_utc"]),
        0x0447: (PRE_SYSCALL_TRACE_BEGIN, ["version", "header_size", "flags", "trace_id", "pid", "tid", "exe_base", "exe_entry_rip", "qpc_timestamp", "filetime_utc", "initial_stack_blob_id", "reason_sid", "reserved", "ctx_rax", "ctx_rbx", "ctx_rcx", "ctx_rdx", "ctx_rsi", "ctx_rdi", "ctx_rbp", "ctx_rsp", "ctx_r8", "ctx_r9", "ctx_r10", "ctx_r11", "ctx_r12", "ctx_r13", "ctx_r14", "ctx_r15", "ctx_rip", "ctx_eflags"]),
        0x0448: (PRE_SYSCALL_TRACE_STEP, ["version", "header_size", "flags", "trace_id", "step_index", "pid", "tid", "qpc_timestamp", "filetime_utc", "rip_before", "rip_after", "module_id", "module_base", "module_offset", "stack_before_blob_id", "stack_after_blob_id", "module_path_sid", "event_sid", "before_rax", "before_rbx", "before_rcx", "before_rdx", "before_rsi", "before_rdi", "before_rbp", "before_rsp", "before_r8", "before_r9", "before_r10", "before_r11", "before_r12", "before_r13", "before_r14", "before_r15", "before_rip", "before_eflags", "after_rax", "after_rbx", "after_rcx", "after_rdx", "after_rsi", "after_rdi", "after_rbp", "after_rsp", "after_r8", "after_r9", "after_r10", "after_r11", "after_r12", "after_r13", "after_r14", "after_r15", "after_rip", "after_eflags"]),
        0x0449: (PRE_SYSCALL_TRACE_END, ["version", "header_size", "flags", "trace_id", "step_count", "pid", "tid", "qpc_timestamp", "filetime_utc", "first_syscall_site_id", "first_syscall_address", "first_syscall_number", "first_syscall_name_sid", "reason_sid", "reserved", "final_stack_blob_id", "ctx_rax", "ctx_rbx", "ctx_rcx", "ctx_rdx", "ctx_rsi", "ctx_rdi", "ctx_rbp", "ctx_rsp", "ctx_r8", "ctx_r9", "ctx_r10", "ctx_r11", "ctx_r12", "ctx_r13", "ctx_r14", "ctx_r15", "ctx_rip", "ctx_eflags"]),
        0x044A: (PRE_SYSCALL_MEMORY_WRITE, ["version", "header_size", "flags", "trace_id", "step_index", "pid", "tid", "destination_address", "size", "before_blob_id", "after_blob_id", "kind_sid", "source_sid"]),
        0x044B: (BETWEEN_SYSCALL_TRACE_BEGIN, ["version", "header_size", "flags", "trace_id", "boundary_index", "from_call_id", "from_global_syscall_seq", "pid", "tid", "from_syscall_number", "from_syscall_name_sid", "qpc_timestamp", "filetime_utc", "start_stack_blob_id", "return_rip", "reason_sid", "reserved", "ctx_rax", "ctx_rbx", "ctx_rcx", "ctx_rdx", "ctx_rsi", "ctx_rdi", "ctx_rbp", "ctx_rsp", "ctx_r8", "ctx_r9", "ctx_r10", "ctx_r11", "ctx_r12", "ctx_r13", "ctx_r14", "ctx_r15", "ctx_rip", "ctx_eflags"]),
        0x044C: (BETWEEN_SYSCALL_TRACE_STEP, ["version", "header_size", "flags", "trace_id", "boundary_index", "step_index", "pid", "tid", "qpc_timestamp", "filetime_utc", "rip_before", "rip_after", "module_id", "module_base", "module_offset", "stack_before_blob_id", "stack_after_blob_id", "module_path_sid", "event_sid", "before_rax", "before_rbx", "before_rcx", "before_rdx", "before_rsi", "before_rdi", "before_rbp", "before_rsp", "before_r8", "before_r9", "before_r10", "before_r11", "before_r12", "before_r13", "before_r14", "before_r15", "before_rip", "before_eflags", "after_rax", "after_rbx", "after_rcx", "after_rdx", "after_rsi", "after_rdi", "after_rbp", "after_rsp", "after_r8", "after_r9", "after_r10", "after_r11", "after_r12", "after_r13", "after_r14", "after_r15", "after_rip", "after_eflags"]),
        0x044D: (BETWEEN_SYSCALL_TRACE_END, ["version", "header_size", "flags", "trace_id", "boundary_index", "step_count", "from_call_id", "to_call_id", "to_syscall_site_id", "to_syscall_address", "pid", "tid", "to_syscall_number", "to_syscall_name_sid", "qpc_timestamp", "filetime_utc", "final_stack_blob_id", "reason_sid", "reserved", "ctx_rax", "ctx_rbx", "ctx_rcx", "ctx_rdx", "ctx_rsi", "ctx_rdi", "ctx_rbp", "ctx_rsp", "ctx_r8", "ctx_r9", "ctx_r10", "ctx_r11", "ctx_r12", "ctx_r13", "ctx_r14", "ctx_r15", "ctx_rip", "ctx_eflags"]),
        0x044E: (BETWEEN_SYSCALL_MEMORY_WRITE, ["version", "header_size", "flags", "trace_id", "boundary_index", "step_index", "pid", "tid", "destination_address", "size", "before_blob_id", "after_blob_id", "kind_sid", "source_sid"]),
        0x044F: (BETWEEN_SYSCALL_MEMORY_ACCESS, ["version", "header_size", "flags", "trace_id", "boundary_index", "step_index", "pid", "tid", "rip", "effective_address", "size", "before_blob_id", "after_blob_id", "access_kind_sid", "classification_sid", "base_reg", "index_reg", "scale", "displacement", "instruction_blob_id", "reserved"]),
        0x0450: (BETWEEN_SYSCALL_POINTER_BLOB, ["version", "header_size", "flags", "trace_id", "boundary_index", "step_index", "pid", "tid", "pointer_value", "region_base", "region_size", "blob_id", "source_sid", "classification_sid", "access_kind_sid", "reserved"]),
        0x0451: (BETWEEN_SYSCALL_LIVE_CONTEXT, ["version", "header_size", "flags", "trace_id", "boundary_index", "step_index", "pid", "tid", "stage_sid", "reserved", "peb_address", "teb_address", "process_parameters", "process_heap", "ldr", "stack_blob_id", "peb_blob_id", "teb_blob_id", "process_parameters_blob_id", "process_heap_blob_id", "ldr_blob_id"]),
        0x0460: (DECISION_CALL_STACK, ["version", "header_size", "flags", "call_stack_id", "boundary_index", "step_index", "pid", "tid", "phase_sid", "frame_index", "rip", "rsp", "rbp", "module_id", "module_base", "module_offset", "unwind_status_sid", "reserved"]),
        0x0461: (DECISION_BRANCH, ["version", "header_size", "flags", "call_stack_id", "boundary_index", "step_index", "order_from_syscall", "pid", "tid", "rip", "module_id", "module_base", "module_offset", "fallthrough_target", "taken_target", "was_taken", "operand_blob_id"]),
        0x0462: (DECISION_RIP_WINDOW, ["version", "header_size", "flags", "call_stack_id", "boundary_index", "step_index", "order_index", "pid", "tid", "phase_sid", "rip", "module_id", "module_base", "module_offset"]),
        0x0463: (HEAP_SNAPSHOT_FIELD, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "phase_sid", "value_kind_sid", "heap_base", "heap_region_size", "field_offset", "value", "target_structure_id", "classification_sid", "reserved"]),
        0x0464: (HEAP_FIELD_EVENT, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "heap_base", "field_offset", "old_value", "new_value", "writer_rip", "writer_module_id", "writer_module_offset", "call_stack_id"]),
        0x0465: (HEAP_WRITE_EVENT, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "destination_address", "size", "before_blob_id", "after_blob_id", "writer_rip", "writer_module_id", "writer_module_offset", "write_source_kind_sid", "reserved", "target_structure_id"]),
        0x0466: (OBJECT_INSTANCE, ["version", "header_size", "flags", "object_id", "first_boundary_index", "pid", "tid", "object_kind_sid", "source_sid", "guest_address", "creator_rip", "creator_module_id", "creator_module_offset", "creator_call_stack_id", "related_handle", "parent_object_id", "backing_heap_base", "initial_blob_id"]),
        0x0467: (OBJECT_FIELD_EVENT, ["version", "header_size", "flags", "object_id", "boundary_index", "step_index", "pid", "tid", "field_offset", "old_value", "new_value", "writer_rip", "writer_module_id", "writer_module_offset", "call_stack_id"]),
        0x0468: (HANDLE_STATE, ["version", "header_size", "flags", "boundary_index", "pid", "tid", "handle_value", "object_id", "object_kind_sid", "granted_access", "handle_attributes", "reserved", "creator_syscall_index", "creator_rip"]),
        0x0469: (HANDLE_EVENT, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "handle_value", "event_kind_sid", "reserved", "object_id", "rip"]),
        0x046A: (LOADER_STATE, ["version", "header_size", "flags", "boundary_index", "pid", "tid", "module_id", "base", "size", "load_count", "flags32", "reserved", "ldr_entry_blob_id"]),
        0x046B: (LOADER_WRITE_EVENT, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "target_kind_sid", "reserved", "target_address", "size", "before_blob_id", "after_blob_id", "writer_rip", "writer_module_id", "writer_module_offset", "call_stack_id"]),
        0x046C: (HELPER_CHAIN, ["version", "header_size", "flags", "boundary_index", "syscall_index", "helper_chain_id", "pid", "tid", "depth", "reserved", "rip", "module_id", "module_offset"]),
        0x046D: (HELPER_ALLOC_CONTEXT, ["version", "header_size", "flags", "boundary_index", "helper_chain_id", "pid", "tid", "helper_rip", "helper_module_id", "helper_module_offset", "arg_index", "arg_name_sid", "raw_value", "pointee_blob_id", "related_object_id", "related_heap_base"]),
        0x046E: (POINTER_SEMANTIC, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "source_kind_sid", "classification_sid", "source_address", "source_rip", "pointer_value", "region_base", "region_size", "object_id", "structure_id", "blob_id"]),
        0x046F: (RECOGNIZED_STRUCTURE, ["version", "header_size", "flags", "structure_id", "first_boundary_index", "pid", "tid", "structure_kind_sid", "reserved", "base_address", "owner_object_id", "owner_heap_base"]),
        0x0470: (WRITE_PROVENANCE, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "destination_address", "size", "before_blob_id", "after_blob_id", "writer_rip", "writer_module_id", "writer_module_offset", "write_source_kind_sid", "reserved", "helper_chain_id"]),
        0x0471: (DECISION_HOTSPOT, ["version", "header_size", "flags", "boundary_index", "pid", "tid", "hotspot_kind_sid", "summary_string_sid", "primary_rip", "module_id", "module_offset", "related_heap_base", "related_object_id"]),
        0x0472: (BARRIER_FOCUS_LINK, ["version", "header_size", "flags", "boundary_index", "step_index", "pid", "tid", "focus_sid", "category_sid", "label_sid", "reserved", "rip", "address", "blob_id", "related_object_id", "related_heap_base", "helper_chain_id", "field_offset", "value"]),
    }
    spec = table.get(rec.type)
    if not spec or len(rec.payload) < spec[0].size:
        return None
    values = spec[0].unpack_from(rec.payload, 0)
    row = dict(zip(spec[1], values))
    for key in list(row.keys()):
        if key.endswith("_sid"):
            row[key[:-4]] = trace.s(row[key])
    return row


def parse_module_snapshot(trace: TcwtTrace, rec: Record) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    if len(rec.payload) < MODULE_SNAPSHOT.size:
        return None
    values = MODULE_SNAPSHOT.unpack_from(rec.payload, 0)
    snap = dict(zip(["version", "header_size", "flags", "call_id", "pid", "tid", "module_count", "reason_sid"], values))
    snap["reason"] = trace.s(snap["reason_sid"])
    rows: list[dict[str, Any]] = []
    pos = MODULE_SNAPSHOT.size
    for index in range(snap["module_count"]):
        if pos + MODULE_SNAPSHOT_ENTRY.size > len(rec.payload):
            break
        ev = MODULE_SNAPSHOT_ENTRY.unpack_from(rec.payload, pos)
        pos += MODULE_SNAPSHOT_ENTRY.size
        rows.append({
            "call_id": snap["call_id"], "pid": snap["pid"], "tid": snap["tid"], "index": index,
            "module_id": ev[0], "base": ev[1], "size": ev[2], "load_sequence": ev[3],
            "unload_sequence": ev[4], "path_sid": ev[5], "path": trace.s(ev[5]), "flags": ev[6],
        })
    return snap, rows


def parse_handle_snapshot(trace: TcwtTrace, rec: Record) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    if len(rec.payload) < HANDLE_TABLE_SNAPSHOT.size:
        return None
    values = HANDLE_TABLE_SNAPSHOT.unpack_from(rec.payload, 0)
    snap = dict(zip(["version", "header_size", "flags", "call_id", "pid", "tid", "handle_count", "reason_sid"], values))
    snap["reason"] = trace.s(snap["reason_sid"])
    rows: list[dict[str, Any]] = []
    pos = HANDLE_TABLE_SNAPSHOT.size
    for index in range(snap["handle_count"]):
        if pos + HANDLE_TABLE_ENTRY.size > len(rec.payload):
            break
        ev = HANDLE_TABLE_ENTRY.unpack_from(rec.payload, pos)
        pos += HANDLE_TABLE_ENTRY.size
        rows.append({
            "call_id": snap["call_id"], "pid": snap["pid"], "tid": snap["tid"], "index": index,
            "handle_value": ev[0], "object_id": ev[1], "object_type_sid": ev[2],
            "object_type": trace.s(ev[2]), "semantic_sid": ev[3], "semantic": trace.s(ev[3]), "flags": ev[4],
        })
    return snap, rows
