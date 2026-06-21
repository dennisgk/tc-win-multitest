from __future__ import annotations

from pathlib import Path
from typing import Sequence

from h5writer import convert_traces
from util import default_tracer_path, ensure_dir, path_arg, run_checked, safe_run_name


DEFAULT_TRACE_OPTIONS = [
    "--timeout-sec", "10",
    "--kill-on-timeout",
    "--max-events", "120",
    "--capture-handles",
    "--stack-bytes", "2048",
    "--syscalls", "all",
]


def run_batch(
    app: str | Path,
    output_h5: str | Path,
    runs: int,
    work_dir: str | Path,
    tracer: str | Path | None = None,
    trace_options: Sequence[str] | None = None,
    include_blob_bytes: bool = True,
) -> list[Path]:
    app = Path(app)
    tracer_path = Path(tracer) if tracer else default_tracer_path()
    work = Path(work_dir)
    ensure_dir(work)
    opts = list(trace_options) if trace_options is not None else list(DEFAULT_TRACE_OPTIONS)
    traces: list[Path] = []
    for i in range(runs):
        trace_path = work / f"{safe_run_name(i)}.tcwtrace"
        cmd = [path_arg(tracer_path), "trace", "--out", path_arg(trace_path), *opts, "--", path_arg(app)]
        result = run_checked(cmd, cwd=tracer_path.parent)
        log_path = work / f"{safe_run_name(i)}.log"
        log_path.write_text(result.stdout, encoding="utf-8")
        traces.append(trace_path)
    convert_traces(traces, output_h5, include_blob_bytes=include_blob_bytes)
    return traces
