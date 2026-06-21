from __future__ import annotations

from pathlib import Path
from typing import Any

import h5py
import numpy as np

from schema import H5_SCHEMA_VERSION, RECORD_TYPES
from tcwt import parse_blob, parse_handle_snapshot, parse_module, parse_module_snapshot, parse_simple_struct, parse_syscall, read_trace


def _str_dtype():
    return h5py.string_dtype(encoding="utf-8")


def _write_table(group: h5py.Group, name: str, rows: list[dict[str, Any]]) -> None:
    sg = group.require_group(name)
    sg.attrs["row_count"] = len(rows)
    if not rows:
        return
    keys = sorted({k for row in rows for k in row.keys() if not isinstance(row.get(k), (tuple, list, bytes, bytearray))})
    for key in keys:
        vals = [row.get(key, "") for row in rows]
        if any(isinstance(v, str) for v in vals):
            sg.create_dataset(key, data=np.array([str(v) for v in vals], dtype=object), dtype=_str_dtype())
        elif any(isinstance(v, float) for v in vals):
            sg.create_dataset(key, data=np.array([v or 0.0 for v in vals], dtype=np.float64))
        else:
            ints = [int(v or 0) for v in vals]
            dtype = np.int64 if any(v < 0 for v in ints) else np.uint64
            sg.create_dataset(key, data=np.array(ints, dtype=dtype))


def _write_contexts(group: h5py.Group, syscalls: list[dict[str, Any]]) -> None:
    if not syscalls:
        return
    names = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags"]
    cg = group.require_group("contexts")
    cg.create_dataset("register_names", data=np.array(names, dtype=object), dtype=_str_dtype())
    cg.create_dataset("before", data=np.array([row["before_context"] for row in syscalls], dtype=np.uint64))
    cg.create_dataset("after", data=np.array([row["after_context"] for row in syscalls], dtype=np.uint64))


def write_trace_group(h5: h5py.File, run_name: str, trace_path: str | Path, include_blob_bytes: bool = True) -> h5py.Group:
    trace = read_trace(trace_path)
    run = h5.require_group("runs").create_group(run_name)
    run.attrs["source_path"] = str(Path(trace_path).resolve())
    run.attrs["schema"] = H5_SCHEMA_VERSION
    header = run.create_group("header")
    for key, value in trace.header.items():
        header.attrs[key] = value

    record_rows = []
    modules = []
    blobs = []
    syscalls = []
    args = []
    handles = []
    objects = []
    paths = []
    semantic_gaps = []
    replay_results = []
    replay_handle_maps = []
    replay_memory = []
    replay_file = []
    replay_registry = []
    replay_wait = []
    model_required = []
    replay_readiness = []
    module_snapshots = []
    module_snapshot_entries = []
    syscall_module_context = []
    memory_writes = []
    handle_snapshots = []
    handle_snapshot_entries = []
    thread_timeline = []
    process_state = []
    transitions = []
    pre_syscall_trace_begin = []
    pre_syscall_trace_steps = []
    pre_syscall_trace_end = []
    pre_syscall_memory_writes = []
    between_syscall_trace_begin = []
    between_syscall_trace_steps = []
    between_syscall_trace_end = []
    between_syscall_memory_writes = []
    between_syscall_memory_accesses = []
    between_syscall_pointer_blobs = []
    between_syscall_live_context = []
    decision_call_stacks = []
    decision_branches = []
    decision_rip_windows = []
    heap_snapshots = []
    heap_field_events = []
    heap_write_events = []
    object_instances = []
    object_field_events = []
    handle_state = []
    handle_events = []
    loader_state = []
    loader_write_events = []
    helper_chains = []
    helper_alloc_context = []
    pointer_semantics = []
    recognized_structures = []
    write_provenance = []
    decision_hotspots = []
    barrier_focus = []

    for rec in trace.records:
        record_rows.append({
            "offset": rec.offset, "type": rec.type, "type_name": rec.type_name, "flags": rec.flags,
            "header_size": rec.header_size, "payload_size": rec.payload_size,
            "sequence_id": rec.sequence_id, "qpc_timestamp": rec.qpc_timestamp,
            "payload_crc32c": rec.payload_crc32c, "header_crc32c": rec.header_crc32c,
        })
        if rec.type in (0x0120, 0x0121):
            row = parse_module(trace, rec)
            if row: modules.append(row)
        elif rec.type == 0x0201:
            row = parse_blob(trace, rec, include_blob_bytes)
            if row:
                data = row.pop("data", None)
                blobs.append(row)
                if include_blob_bytes and data:
                    bg = run.require_group("blob_bytes")
                    bg.create_dataset(str(row["blob_id"]), data=np.frombuffer(data, dtype=np.uint8), compression="gzip")
        elif rec.type == 0x0310:
            parsed = parse_syscall(trace, rec)
            if parsed:
                row, arg_rows = parsed
                syscalls.append(row)
                args.extend(arg_rows)
        else:
            if rec.type == 0x0440:
                parsed = parse_module_snapshot(trace, rec)
                if parsed:
                    snap, entries = parsed
                    module_snapshots.append(snap)
                    module_snapshot_entries.extend(entries)
                continue
            if rec.type == 0x0443:
                parsed = parse_handle_snapshot(trace, rec)
                if parsed:
                    snap, entries = parsed
                    handle_snapshots.append(snap)
                    handle_snapshot_entries.extend(entries)
                continue
            row = parse_simple_struct(trace, rec)
            if not row:
                continue
            if rec.type in (0x0400, 0x0401): handles.append(row)
            elif rec.type == 0x0410: objects.append(row)
            elif rec.type in (0x0411, 0x0414): paths.append(row)
            elif rec.type == 0x0412: semantic_gaps.append(row)
            elif rec.type == 0x0420: replay_results.append(row)
            elif rec.type == 0x0421: replay_handle_maps.append(row)
            elif rec.type == 0x0422: replay_memory.append(row)
            elif rec.type == 0x0423: replay_file.append(row)
            elif rec.type == 0x0424: replay_registry.append(row)
            elif rec.type == 0x0425: replay_wait.append(row)
            elif rec.type == 0x0430: model_required.append(row)
            elif rec.type == 0x0431: replay_readiness.append(row)
            elif rec.type == 0x0441: syscall_module_context.append(row)
            elif rec.type == 0x0442: memory_writes.append(row)
            elif rec.type == 0x0444: thread_timeline.append(row)
            elif rec.type == 0x0445: process_state.append(row)
            elif rec.type == 0x0446: transitions.append(row)
            elif rec.type == 0x0447: pre_syscall_trace_begin.append(row)
            elif rec.type == 0x0448: pre_syscall_trace_steps.append(row)
            elif rec.type == 0x0449: pre_syscall_trace_end.append(row)
            elif rec.type == 0x044A: pre_syscall_memory_writes.append(row)
            elif rec.type == 0x044B: between_syscall_trace_begin.append(row)
            elif rec.type == 0x044C: between_syscall_trace_steps.append(row)
            elif rec.type == 0x044D: between_syscall_trace_end.append(row)
            elif rec.type == 0x044E: between_syscall_memory_writes.append(row)
            elif rec.type == 0x044F: between_syscall_memory_accesses.append(row)
            elif rec.type == 0x0450: between_syscall_pointer_blobs.append(row)
            elif rec.type == 0x0451: between_syscall_live_context.append(row)
            elif rec.type == 0x0460: decision_call_stacks.append(row)
            elif rec.type == 0x0461: decision_branches.append(row)
            elif rec.type == 0x0462: decision_rip_windows.append(row)
            elif rec.type == 0x0463: heap_snapshots.append(row)
            elif rec.type == 0x0464: heap_field_events.append(row)
            elif rec.type == 0x0465: heap_write_events.append(row)
            elif rec.type == 0x0466: object_instances.append(row)
            elif rec.type == 0x0467: object_field_events.append(row)
            elif rec.type == 0x0468: handle_state.append(row)
            elif rec.type == 0x0469: handle_events.append(row)
            elif rec.type == 0x046A: loader_state.append(row)
            elif rec.type == 0x046B: loader_write_events.append(row)
            elif rec.type == 0x046C: helper_chains.append(row)
            elif rec.type == 0x046D: helper_alloc_context.append(row)
            elif rec.type == 0x046E: pointer_semantics.append(row)
            elif rec.type == 0x046F: recognized_structures.append(row)
            elif rec.type == 0x0470: write_provenance.append(row)
            elif rec.type == 0x0471: decision_hotspots.append(row)
            elif rec.type == 0x0472: barrier_focus.append(row)

    _write_table(run, "records", record_rows)
    strings = [{"id": sid, "text": text} for sid, text in sorted(trace.strings.items())]
    _write_table(run, "strings", strings)
    _write_table(run, "string_ids", [{"string_id": sid, "value": text} for sid, text in sorted(trace.strings.items())])
    _write_table(run, "modules", modules)
    module_id_rows = []
    seen_modules = set()
    for row in modules:
        mid = row.get("module_id", 0)
        if mid in seen_modules:
            continue
        seen_modules.add(mid)
        module_id_rows.append({
            "module_id": mid,
            "path_string_id": row.get("path_sid", 0),
            "path": row.get("path", ""),
            "base": row.get("base", 0),
            "size": row.get("size", 0),
        })
    _write_table(run, "module_ids", module_id_rows)
    _write_table(run, "blobs", blobs)
    _write_table(run, "syscalls", [{k: v for k, v in row.items() if k not in ("before_context", "after_context")} for row in syscalls])
    _write_contexts(run, syscalls)
    _write_table(run, "args", args)
    _write_table(run, "handles", handles)
    _write_table(run, "objects", objects)
    _write_table(run, "paths", paths)
    _write_table(run, "semantic_gaps", semantic_gaps)
    _write_table(run, "module_snapshots", module_snapshots)
    _write_table(run, "module_snapshot_entries", module_snapshot_entries)
    _write_table(run, "syscall_module_context", syscall_module_context)
    _write_table(run, "memory_writes", memory_writes)
    _write_table(run, "handle_snapshots", handle_snapshots)
    _write_table(run, "handle_snapshot_entries", handle_snapshot_entries)
    _write_table(run, "thread_timeline", thread_timeline)
    _write_table(run, "process_state", process_state)
    _write_table(run, "transitions", transitions)
    _write_table(run, "pre_syscall_trace_begin", pre_syscall_trace_begin)
    _write_table(run, "pre_syscall_trace_steps", pre_syscall_trace_steps)
    _write_table(run, "pre_syscall_trace_end", pre_syscall_trace_end)
    _write_table(run, "pre_syscall_memory_writes", pre_syscall_memory_writes)
    _write_table(run, "between_syscall_trace_begin", between_syscall_trace_begin)
    _write_table(run, "between_syscall_trace_steps", between_syscall_trace_steps)
    _write_table(run, "between_syscall_trace_end", between_syscall_trace_end)
    _write_table(run, "between_syscall_memory_writes", between_syscall_memory_writes)
    _write_table(run, "between_syscall_memory_accesses", between_syscall_memory_accesses)
    _write_table(run, "between_syscall_pointer_blobs", between_syscall_pointer_blobs)
    _write_table(run, "between_syscall_live_context", between_syscall_live_context)
    _write_table(run, "decision_call_stacks", decision_call_stacks)
    _write_table(run, "decision_branches", decision_branches)
    _write_table(run, "decision_rip_windows", decision_rip_windows)
    _write_table(run, "heap_snapshots", heap_snapshots)
    _write_table(run, "heap_field_events", heap_field_events)
    _write_table(run, "heap_write_events", heap_write_events)
    _write_table(run, "object_instances", object_instances)
    _write_table(run, "object_field_events", object_field_events)
    _write_table(run, "handle_state", handle_state)
    _write_table(run, "handle_events", handle_events)
    _write_table(run, "loader_state", loader_state)
    _write_table(run, "loader_write_events", loader_write_events)
    _write_table(run, "helper_chains", helper_chains)
    _write_table(run, "helper_alloc_context", helper_alloc_context)
    _write_table(run, "pointer_semantics", pointer_semantics)
    _write_table(run, "recognized_structures", recognized_structures)
    _write_table(run, "write_provenance", write_provenance)
    _write_table(run, "decision_hotspots", decision_hotspots)
    _write_table(run, "barrier_focus_links", barrier_focus)
    focus_root = run.require_group("barrier_focus")
    easy = focus_root.require_group("easygui_67_68")
    focus_rows = [row for row in barrier_focus if row.get("focus") == "easygui_67_68"]
    _write_table(easy, "helper_chains", [row for row in focus_rows if row.get("category") == "helper_chains"])
    _write_table(easy, "object_reads", [row for row in focus_rows if row.get("category") == "object_reads"])
    _write_table(easy, "heap_transitions", [row for row in focus_rows if row.get("category") == "heap_transitions"])
    _write_table(easy, "focused_blobs", [row for row in focus_rows if row.get("category") == "focused_blobs"])
    replay = run.require_group("replay")
    _write_table(replay, "syscall_results", replay_results)
    _write_table(replay, "handle_maps", replay_handle_maps)
    _write_table(replay, "memory_effects", replay_memory)
    _write_table(replay, "file_effects", replay_file)
    _write_table(replay, "registry_effects", replay_registry)
    _write_table(replay, "wait_effects", replay_wait)
    _write_table(replay, "model_required", model_required)
    _write_table(replay, "readiness", replay_readiness)
    run.attrs["record_count"] = len(record_rows)
    run.attrs["syscall_count"] = len(syscalls)
    run.attrs["blob_count"] = len(blobs)
    return run


def convert_traces(trace_paths: list[str | Path], output: str | Path, include_blob_bytes: bool = True) -> Path:
    output = Path(output)
    if output.exists():
        output.unlink()
    with h5py.File(output, "w") as h5:
        h5.attrs["schema"] = H5_SCHEMA_VERSION
        h5.attrs["source_count"] = len(trace_paths)
        type_names = [{"type": k, "name": v} for k, v in sorted(RECORD_TYPES.items())]
        _write_table(h5, "record_type_dictionary", type_names)
        for i, path in enumerate(trace_paths):
            write_trace_group(h5, f"run_{i:03d}", path, include_blob_bytes=include_blob_bytes)
    return output
