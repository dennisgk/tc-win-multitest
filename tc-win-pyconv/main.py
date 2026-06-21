from __future__ import annotations

import argparse
from pathlib import Path

from batch import DEFAULT_TRACE_OPTIONS, run_batch
from h5writer import convert_traces


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Convert tc-win-multitest .tcwtrace files to labeled HDF5.")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("convert", help="Convert one or more .tcwtrace files into one H5 file.")
    c.add_argument("--in", dest="inputs", nargs="+", required=True, help="Input .tcwtrace file(s).")
    c.add_argument("--out", required=True, help="Output .h5 path.")
    c.add_argument("--no-blob-bytes", action="store_true", help="Do not copy raw MEMORY_BLOB bytes into H5.")

    b = sub.add_parser("batch", help="Run tc-win-multitest repeatedly and combine traces into one H5 file.")
    b.add_argument("--app", required=True, help="Application executable to trace.")
    b.add_argument("--out", required=True, help="Output combined .h5 path.")
    b.add_argument("--runs", type=int, default=100, help="Number of repetitions.")
    b.add_argument("--work-dir", default="tc-win-pyconv-runs", help="Directory for intermediate traces and logs.")
    b.add_argument("--tracer", default=None, help="Path to tc-win-multitest.exe. Defaults to repo root executable.")
    b.add_argument("--no-blob-bytes", action="store_true", help="Do not copy raw MEMORY_BLOB bytes into H5.")
    b.add_argument("--trace-option", action="append", default=None, help="Extra/raw trace option token. If supplied, overrides default trace options; repeat for each token.")
    b.add_argument("--show-default-trace-options", action="store_true", help="Print default batch trace options and exit.")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "convert":
        out = convert_traces([Path(x) for x in args.inputs], args.out, include_blob_bytes=not args.no_blob_bytes)
        print(f"wrote {out}")
        return 0
    if args.command == "batch":
        if args.show_default_trace_options:
            print(" ".join(DEFAULT_TRACE_OPTIONS))
            return 0
        trace_options = args.trace_option if args.trace_option else None
        traces = run_batch(
            app=args.app,
            output_h5=args.out,
            runs=args.runs,
            work_dir=args.work_dir,
            tracer=args.tracer,
            trace_options=trace_options,
            include_blob_bytes=not args.no_blob_bytes,
        )
        print(f"wrote {args.out} from {len(traces)} traces")
        return 0
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
