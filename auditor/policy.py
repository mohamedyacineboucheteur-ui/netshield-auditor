"""Local allowlist and baseline policy loader/saver (`policy.json`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.json"

DEFAULT_POLICY: dict[str, Any] = {
    "trusted_ports": [80, 443, 53, 123, 5353],
    "trusted_processes": [
        "python.exe",
        "python3",
        "sshd",
        "nginx",
        "svchost.exe",
        "System",
        "lsass.exe",
        "services.exe",
    ],
    "expected_bindings": [
        {
            "port": 8765,
            "protocol": "TCP",
            "address": "127.0.0.1",
            "process": "python.exe",
            "note": "NetShield Auditor Local UI",
        }
    ],
}


def normalize_policy(raw: Any) -> dict[str, Any]:
    """Validate and normalize a policy structure into canonical types."""
    if not isinstance(raw, dict):
        raw = {}

    trusted_ports: list[int] = []
    for p in raw.get("trusted_ports", []):
        try:
            port_num = int(p)
            if 1 <= port_num <= 65535 and port_num not in trusted_ports:
                trusted_ports.append(port_num)
        except (TypeError, ValueError):
            continue

    trusted_processes: list[str] = []
    for proc in raw.get("trusted_processes", []):
        cleaned = str(proc).strip()
        if cleaned and cleaned not in trusted_processes:
            trusted_processes.append(cleaned)

    expected_bindings: list[dict[str, Any]] = []
    for item in raw.get("expected_bindings", []):
        if not isinstance(item, dict):
            continue
        try:
            port_num = int(item.get("port", 0))
        except (TypeError, ValueError):
            continue
        if not (1 <= port_num <= 65535):
            continue
        proto = str(item.get("protocol", "TCP")).upper()
        if proto not in ("TCP", "UDP", "ANY"):
            proto = "TCP"
        expected_bindings.append(
            {
                "port": port_num,
                "protocol": proto,
                "address": str(item.get("address", "*")).strip() or "*",
                "process": str(item.get("process", "")).strip(),
                "note": str(item.get("note", "")).strip(),
            }
        )

    return {
        "trusted_ports": sorted(trusted_ports),
        "trusted_processes": trusted_processes,
        "expected_bindings": expected_bindings,
    }


def load_policy(path: Path | None = None) -> dict[str, Any]:
    """Load `policy.json` from disk, falling back to DEFAULT_POLICY."""
    target = path or DEFAULT_POLICY_PATH
    if not target.exists():
        return normalize_policy(DEFAULT_POLICY)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return normalize_policy(data)
    except (OSError, json.JSONDecodeError):
        return normalize_policy(DEFAULT_POLICY)


def save_policy(data: Any, path: Path | None = None) -> dict[str, Any]:
    """Normalize and persist policy JSON to disk."""
    normalized = normalize_policy(data)
    target = path or DEFAULT_POLICY_PATH
    target.write_text(json.dumps(normalized, ensure_ascii=False, indent=2), encoding="utf-8")
    return normalized


def match_policy_for_socket(
    port: int,
    protocol: str,
    address: str,
    process: str,
    policy: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Return (is_allowed_baseline, reason) for a parsed listening socket."""
    if not policy:
        return False, ""

    norm_proto = protocol.upper()
    norm_addr = address.lower()
    norm_proc = process.lower()

    for binding in policy.get("expected_bindings", []):
        if binding["port"] != port:
            continue
        b_proto = binding.get("protocol", "ANY").upper()
        if b_proto not in ("ANY", norm_proto):
            continue
        b_addr = binding.get("address", "*").lower()
        if b_addr not in ("*", "any", norm_addr):
            continue
        b_proc = binding.get("process", "").lower()
        if b_proc and norm_proc and b_proc not in norm_proc:
            continue
        return True, binding.get("note") or "Expected binding in policy.json"

    trusted_ports = set(policy.get("trusted_ports", []))
    trusted_procs = {p.lower() for p in policy.get("trusted_processes", [])}

    if port in trusted_ports:
        if not trusted_procs or any(tp in norm_proc for tp in trusted_procs) or norm_proc == "unknown":
            return True, "Trusted port in policy.json"

    if norm_proc and any(tp == norm_proc for tp in trusted_procs) and port >= 49152:
        return True, f"Trusted OS process '{process}' dynamic port"

    return False, ""
