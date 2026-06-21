from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Iterable


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def run_checked(args: Iterable[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
    )


def repo_root_from_converter() -> Path:
    return Path(__file__).resolve().parents[1]


def default_tracer_path() -> Path:
    exe = repo_root_from_converter() / "tc-win-multitest.exe"
    if not exe.exists():
        raise FileNotFoundError(f"tracer not found: {exe}")
    return exe


def safe_run_name(index: int) -> str:
    return f"run_{index:03d}"


def path_arg(path: os.PathLike[str] | str) -> str:
    return str(Path(path))
