# tc-win-pyconv

`tc-win-pyconv` converts `.tcwtrace` files emitted by `tc-win-multitest.exe` into labeled HDF5 files and can run repeated trace batches before combining the results.

## Commands

Convert existing traces:

```powershell
python tc-win-pyconv\main.py convert --in fileio.tcwtrace --out fileio.h5
python tc-win-pyconv\main.py convert --in run1.tcwtrace run2.tcwtrace --out combined.h5
```

Run a batch and combine it:

```powershell
python tc-win-pyconv\main.py batch ^
  --app C:\Users\Dennis\Desktop\EasyGUI.exe ^
  --runs 100 ^
  --out easygui_100.h5 ^
  --work-dir tc-win-pyconv-runs\easygui_100
```

The default batch trace options are:

```text
--timeout-sec 10 --kill-on-timeout --max-events 120 --capture-handles --stack-bytes 2048 --syscalls all
```

Those defaults keep repeated GUI traces bounded while retaining raw stack and pointee bytes for replay. To override them, pass repeated `--trace-option TOKEN` arguments; when any are supplied, they replace the defaults.

Raw blob bytes are copied into H5 by default. `--no-blob-bytes` is available only for analysis workflows that explicitly do not need runtime replay bytes.

## H5 Layout

Top-level:

- `/record_type_dictionary`: numeric TCWT record type to label mapping.
- `/runs`: one group per input trace or batch repetition.

Each `/runs/run_###` group:

- Attributes:
  - `source_path`: original `.tcwtrace` path.
  - `record_count`, `syscall_count`, `blob_count`.
- `/header`: TCWT file header attributes such as version, flags, QPC frequency, and trace UUID.
- `/records`: one row per TREC envelope. Important fields include `offset`, `type`, `type_name`, `sequence_id`, `qpc_timestamp`, `payload_size`, and CRCs.
- `/strings`: TCWT string table as `id` and `text`.
- `/modules`: module load/unload rows with module id, base, size, flags, and path label.
- `/syscalls`: one row per `SYSCALL_COMPLETE`, including call id, PID/TID, syscall number/name, prototype id, timing, return value, stack blob refs, and site id.
- `/contexts/before` and `/contexts/after`: 18-register x64 context arrays for syscall rows. `/contexts/register_names` labels the columns.
- `/args`: one row per captured syscall argument, including index, direction, location, raw before/after values, decoded blob refs, and pointee blob refs.
- `/blobs`: `MEMORY_BLOB` metadata: source address, requested/captured sizes, read status, reason, and source label.
- `/blob_bytes/<blob_id>`: raw bytes for each blob id. These are written by default because runtime replay needs exact stack/pointee bytes.
- `/module_snapshots` and `/module_snapshot_entries`: time-aware module state at syscall boundaries.
- `/syscall_module_context`: syscall entry/return RIP mapped to module id/base/offset.
- `/memory_writes`: stack and pointee write effects with before/after blob ids.
- `/handle_snapshots` and `/handle_snapshot_entries`: per-call handle/object continuity snapshots.
- `/thread_timeline`: thread and syscall timeline events.
- `/process_state`: PEB/TEB/process-state snapshot refs.
- `/transitions`: non-syscall transitions such as module load/unload and exception dispatch.
- `/pre_syscall_trace_begin`, `/pre_syscall_trace_steps`, `/pre_syscall_trace_end`, and `/pre_syscall_memory_writes`: EXE-entry to first-syscall execution trace with RIP transitions, register columns, stack blob refs, and observed stack changes.
- `/between_syscall_trace_begin`, `/between_syscall_trace_steps`, `/between_syscall_trace_end`, `/between_syscall_memory_writes`, `/between_syscall_memory_accesses`, `/between_syscall_pointer_blobs`, and `/between_syscall_live_context`: post-syscall traces between syscall boundaries with RIP transitions, expanded stack blob refs, explicit memory dereference metadata, pointer-followed blobs, boundary PEB/TEB/private-state refs, callback/return boundaries, and sampled import/thunk or ntdll private write effects.
- `/decision_call_stacks`, `/decision_branches`, and `/decision_rip_windows`: post-barrier decision diagnostics with syscall entry/exit stack frames, final conditional branches before a syscall, and compact RIP windows around the boundary.
- `/heap_snapshots`, `/heap_field_events`, `/heap_write_events`, `/object_instances`, `/object_field_events`, `/handle_state`, `/handle_events`, `/loader_state`, and `/loader_write_events`: A5-A9 post-barrier diagnostics for heap-private fields, writer RIP provenance, handle/object identity, and loader/PEB/TEB/private writes.
- `/helper_chains`, `/helper_alloc_context`, `/pointer_semantics`, `/barrier_focus_links`, and `/barrier_focus/easygui_67_68/*`: A10-A13 diagnostics for helper caller paths, helper argument/pointee context, semantic pointer rows, and focused EasyGUI 67/68 barrier views.
- `/recognized_structures`, `/write_provenance`, and `/decision_hotspots`: final post-barrier diagnostics for stable structure ids, unified write provenance, and hotspot summaries.
- `/module_ids` and `/string_ids`: run-local normalized ID tables used by decision diagnostics and downstream analysis.
- `/handles`: handle observed/closed rows.
- `/objects`: semantic object observations.
- `/paths`: path observations and path translations.
- `/semantic_gaps`: syscalls that were captured but not modeled semantically.
- `/replay/syscall_results`: replay return/status summaries.
- `/replay/handle_maps`: Windows handle values mapped to trace object ids.
- `/replay/memory_effects`: allocate/free/protect/map/unmap effects.
- `/replay/file_effects`: create/open/read/write/query/set file effects.
- `/replay/registry_effects`: registry key/value effects.
- `/replay/wait_effects`: wait/timeout result summaries.
- `/replay/model_required`: missing semantic model records.
- `/replay/readiness`: subsystem readiness summaries.

## Interpretation

The H5 file is an analysis-friendly projection of the TCWT binary stream. It keeps record ordering and core identifiers so consumers can join:

- `syscalls.call_id` to `args.call_id` and replay effect `call_id`.
- `args.*_blob` to `blobs.blob_id`.
- handle/object ids across `/handles`, `/objects`, and `/replay/handle_maps`.
- path ids across observed and translated path rows.

The original `.tcwtrace` remains the authoritative binary artifact. The H5 file is meant for Python analysis, machine-learning pipelines, comparison across repeated runs, and replay-model development.
