"""NetShield Auditor defensive configuration and log analysis package."""

from .collector import collect_local_ports
from .parsers import compute_audit_diff, detect_input_type, run_audit
from .policy import load_policy, normalize_policy, save_policy

__all__ = [
    "collect_local_ports",
    "compute_audit_diff",
    "detect_input_type",
    "load_policy",
    "normalize_policy",
    "run_audit",
    "save_policy",
]
