"""Local OS socket/port collector with PID-to-process enrichment (100% local & defensive)."""

from __future__ import annotations

import csv
import io
import platform
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _windows_pid_map() -> dict[int, str]:
    """Collect PID -> image name mapping on Windows using tasklist."""
    pid_map: dict[int, str] = {0: "System Idle Process", 4: "System"}
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            reader = csv.reader(io.StringIO(proc.stdout))
            for row in reader:
                if len(row) >= 2:
                    name = row[0].strip()
                    try:
                        pid = int(row[1].strip())
                        pid_map[pid] = name
                    except ValueError:
                        continue
    except (OSError, subprocess.SubprocessError):
        pass
    return pid_map


def _enrich_windows_netstat(raw_output: str, pid_map: dict[int, str]) -> str:
    """Append resolved process names to Windows `netstat -ano` lines."""
    enriched_lines: list[str] = []
    for line in raw_output.splitlines():
        match = re.match(r"^(\s*(?:TCP|UDP)\s+\S+\s+\S+(?:\s+\S+)?\s+)(\d+)\s*$", line, re.IGNORECASE)
        if match:
            pid = int(match.group(2))
            proc_name = pid_map.get(pid)
            if proc_name:
                enriched_lines.append(f"{line.rstrip()} [proc: {proc_name}]")
                continue
        enriched_lines.append(line)
    return "\n".join(enriched_lines)


def _posix_pid_name(pid: int) -> str:
    proc_comm = Path(f"/proc/{pid}/comm")
    if proc_comm.exists():
        try:
            return proc_comm.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            pass
    try:
        res = subprocess.run(
            ["ps", "-p", str(pid), "-o", "comm="],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _enrich_posix_output(raw_output: str) -> tuple[str, dict[int, str]]:
    pid_map: dict[int, str] = {}
    enriched_lines: list[str] = []
    for line in raw_output.splitlines():
        pid_m = re.search(r"pid=(\d+)", line)
        if pid_m:
            pid = int(pid_m.group(1))
            if pid not in pid_map:
                name = _posix_pid_name(pid)
                if name:
                    pid_map[pid] = name
            if pid in pid_map and f'"{pid_map[pid]}"' not in line:
                enriched_lines.append(f"{line.rstrip()} [proc: {pid_map[pid]}]")
                continue
        enriched_lines.append(line)
    return "\n".join(enriched_lines), pid_map


def collect_local_ports() -> dict[str, Any]:
    """Collect active local sockets and resolve PIDs to process names."""
    system_name = platform.system()
    collected_at = datetime.now(timezone.utc).isoformat()

    if system_name == "Windows":
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0 and not proc.stdout:
            raise RuntimeError(proc.stderr.strip() or "netstat -ano failed")
        pid_map = _windows_pid_map()
        enriched = _enrich_windows_netstat(proc.stdout, pid_map)
        return {
            "platform": system_name,
            "command": "netstat -ano + tasklist",
            "collected_at": collected_at,
            "raw_output": proc.stdout,
            "enriched_output": enriched,
            "resolved_pids": len(pid_map),
        }

    # Linux / macOS fallback chain
    for cmd in (["ss", "-tulnp"], ["netstat", "-tulnp"], ["lsof", "-i", "-P", "-n"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                enriched, pid_map = _enrich_posix_output(proc.stdout)
                return {
                    "platform": system_name,
                    "command": " ".join(cmd),
                    "collected_at": collected_at,
                    "raw_output": proc.stdout,
                    "enriched_output": enriched,
                    "resolved_pids": len(pid_map),
                }
        except OSError:
            continue

    raise RuntimeError(f"No supported socket listing command succeeded on {system_name}")
