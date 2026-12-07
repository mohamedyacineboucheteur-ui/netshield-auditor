"""Defensive parsers, context-aware scoring, policy matching, and audit diffing."""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from .knowledge_base import (
    DYNAMIC_RPC_PORT_RANGE,
    LISTENING_STATES,
    LOCALHOST_BINDINGS,
    NON_LISTENING_TCP_STATES,
    OS_BASELINE_PORTS,
    PORT_RISKS,
    SEVERITY_PENALTY_CAPS,
    SEVERITY_WEIGHTS,
    WILDCARD_BINDINGS,
)
from .policy import match_policy_for_socket

SUPPORTED_MODES = ("auto", "firewall", "ports", "config", "logs", "combined")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _make_finding(
    *,
    finding_id: str,
    category: str,
    severity: str,
    title_en: str,
    title_ar: str,
    description_en: str,
    description_ar: str,
    remediation_en: str,
    remediation_ar: str,
    evidence: str,
    line_number: int | None = None,
    command_hint: str = "",
    policy_status: str = "",
) -> dict[str, Any]:
    return {
        "id": finding_id,
        "category": category,
        "severity": severity,
        "title_en": title_en,
        "title_ar": title_ar,
        "description_en": description_en,
        "description_ar": description_ar,
        "remediation_en": remediation_en,
        "remediation_ar": remediation_ar,
        "evidence": evidence.strip(),
        "line_number": line_number,
        "command_hint": command_hint,
        "policy_status": policy_status,
    }


def _finding_from_port_risk(
    port: int,
    *,
    category: str,
    evidence: str,
    line_number: int | None,
    binding: str = "",
    severity_override: str | None = None,
    policy_status: str = "",
) -> dict[str, Any]:
    risk = PORT_RISKS[port]
    sev = severity_override or risk.severity
    binding_note_en = f" (exposed on {binding})" if binding else ""
    binding_note_ar = f" (مكشوف على {binding})" if binding else ""
    return _make_finding(
        finding_id=f"{category}-port-{port}-{line_number or 0}",
        category=category,
        severity=sev,
        title_en=f"{risk.title_en} (Port {port}/{risk.protocol}){binding_note_en}",
        title_ar=f"{risk.title_ar} (المنفذ {port}/{risk.protocol}){binding_note_ar}",
        description_en=risk.description_en,
        description_ar=risk.description_ar,
        remediation_en=risk.remediation_en,
        remediation_ar=risk.remediation_ar,
        evidence=evidence,
        line_number=line_number,
        command_hint=risk.command_hint,
        policy_status=policy_status,
    )


def detect_input_type(text: str) -> str:
    """Heuristically detect which defensive audit engine best matches the input text."""
    lower = text.lower()
    scores = {
        "firewall": 0,
        "ports": 0,
        "config": 0,
        "logs": 0,
    }

    if any(k in lower for k in ("ufw", "iptables", "chain input", "allow in", "permit ip", "netsh", "firewall")):
        scores["firewall"] += 3
    if re.search(r"\b(anywhere|0\.0\.0\.0/0)\b", lower) and re.search(r"\b(allow|accept|permit)\b", lower):
        scores["firewall"] += 2

    if any(
        k in lower
        for k in (
            "netid",
            "local address",
            "foreign address",
            "proto recv-q",
            "active internet connections",
            "active connections",
            "listening",
            "listen",
        )
    ):
        scores["ports"] += 3
    if re.search(r"\b\d+/(tcp|udp)\s+open\b", lower):
        scores["ports"] += 3
    if re.search(r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|\*):\d{1,5}\b", lower):
        scores["ports"] += 2

    if any(
        k in lower
        for k in (
            "permitrootlogin",
            "passwordauthentication",
            "sshd_config",
            "snmp-server",
            "enable password",
            "transport input",
            "line vty",
            "firmware",
            "openssl",
        )
    ):
        scores["config"] += 3

    if any(
        k in lower
        for k in (
            "failed password",
            "invalid user",
            "authentication failure",
            "[ufw block]",
            "accepted password",
            "sshd[",
            "dpt=",
        )
    ):
        scores["logs"] += 3

    active_types = [name for name, score in scores.items() if score >= 2]
    if len(active_types) > 1:
        return "combined"

    best = max(scores, key=lambda key: scores[key])
    return best if scores[best] > 0 else "combined"


def audit_firewall(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Audit UFW, iptables, Cisco ACL, or generic firewall rules for permissive misconfigurations."""
    findings: list[dict[str, Any]] = []
    parsed_rules: list[dict[str, Any]] = []

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()

        if "default:" in lower and "allow (incoming)" in lower:
            findings.append(
                _make_finding(
                    finding_id=f"fw-default-allow-{idx}",
                    category="firewall",
                    severity="critical",
                    title_en="Firewall Default Incoming Policy is ALLOW",
                    title_ar="سياسة الجدار الناري الافتراضية للوارد هي السماح (ALLOW)",
                    description_en="A default-allow incoming policy exposes every listening service unless explicitly blocked.",
                    description_ar="السماح الافتراضي للاتصالات الواردة يعرّض جميع الخدمات ما لم يتم حجبها صراحةً.",
                    remediation_en="Set the default incoming policy to DENY/DROP and allow only required ports.",
                    remediation_ar="غيّر السياسة الافتراضية للوارد إلى المنع (DENY) واسمح فقط بالمنافذ الضرورية.",
                    evidence=line,
                    line_number=idx,
                    command_hint="sudo ufw default deny incoming && sudo ufw default allow outgoing",
                )
            )
            continue

        if re.search(r"chain\s+(input|forward)\s+\(policy\s+accept\)", lower):
            findings.append(
                _make_finding(
                    finding_id=f"fw-iptables-accept-{idx}",
                    category="firewall",
                    severity="high",
                    title_en="iptables Chain Defaults to ACCEPT",
                    title_ar="سلسلة iptables مضبوطة افتراضياً على ACCEPT",
                    description_en="INPUT or FORWARD chains with POLICY ACCEPT permit unmatched traffic by default.",
                    description_ar="سلاسل INPUT أو FORWARD بسياسة ACCEPT تسمح بمرور أي حركة غير مطابقة.",
                    remediation_en="Allow established connections and explicit services, then set chain policy to DROP.",
                    remediation_ar="اسمح بالاتصالات القائمة والخدمات المحددة ثم اضبط سياسة السلسلة على DROP.",
                    evidence=line,
                    line_number=idx,
                    command_hint="sudo iptables -P INPUT DROP && sudo iptables -P FORWARD DROP",
                )
            )
            continue

        is_allow = bool(re.search(r"\b(allow|accept|permit)\b", lower))
        if not is_allow:
            continue

        is_any_source = bool(
            re.search(r"\b(anywhere|0\.0\.0\.0/0|::/0|any\s+any)\b", lower)
            or re.search(r"permit\s+(ip|tcp|udp)\s+any\b", lower)
        )

        if re.search(
            r"(?:^(?:anywhere|any)\s+allow\s+in\s+anywhere|accept\s+all|--\s+0\.0\.0\.0/0\s+0\.0\.0\.0/0|permit\s+ip\s+any\s+any)",
            lower,
        ):
            findings.append(
                _make_finding(
                    finding_id=f"fw-any-any-{idx}",
                    category="firewall",
                    severity="critical",
                    title_en="Overly Permissive ANY-to-ANY Allow Rule",
                    title_ar="قاعدة سماح مفرطة (ANY إلى ANY)",
                    description_en="Rule permits unrestricted inbound traffic from any source to any destination port.",
                    description_ar="القاعدة تسمح بمرور كافة الاتصالات الواردة من أي مصدر إلى أي منفذ.",
                    remediation_en="Remove blanket allow rules and replace with least-privilege port and subnet rules.",
                    remediation_ar="احذف قاعدة السماح الشاملة واستبدلها بقواعد محددة للمنافذ والشبكات المسموح بها.",
                    evidence=line,
                    line_number=idx,
                    command_hint="sudo ufw status numbered",
                )
            )
            parsed_rules.append({"line": idx, "action": "ALLOW", "port": "ALL", "source": "ANY", "rule": line})
            continue

        cleaned_for_ports = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", "", lower)
        ports_found: set[int] = set()
        for match in re.finditer(
            r"(?:dpt:|--dport\s+|eq\s+|port\s+|to\s+any\s+port\s+|\b)(\d{1,5})(?:/(?:tcp|udp))?\b",
            cleaned_for_ports,
        ):
            val = int(match.group(1))
            if 1 <= val <= 65535:
                ports_found.add(val)

        for port in sorted(ports_found):
            parsed_rules.append(
                {
                    "line": idx,
                    "action": "ALLOW",
                    "port": port,
                    "source": "ANY" if is_any_source else "Restricted",
                    "rule": line,
                }
            )
            if port in PORT_RISKS:
                if port == 22 and not is_any_source:
                    continue
                sev = PORT_RISKS[port].severity
                if is_any_source and sev == "medium":
                    sev = "high"
                findings.append(
                    _finding_from_port_risk(
                        port,
                        category="firewall",
                        evidence=line,
                        line_number=idx,
                        binding="0.0.0.0/0" if is_any_source else "",
                        severity_override=sev,
                    )
                )

    return findings, parsed_rules


def _split_host_port(endpoint: str) -> tuple[str, int] | None:
    """Split `0.0.0.0:8080`, `[::]:445`, or `[::1]:8765` into (address, port)."""
    match = re.match(r"^(\[[^\]]+\]|[^:\s]+):(\d{1,5})$", endpoint.strip())
    if not match:
        return None
    addr = match.group(1).strip("[]")
    port = int(match.group(2))
    if not (1 <= port <= 65535):
        return None
    return addr, port


def _extract_process_and_pid(line: str, explicit_pid: str | None = None) -> tuple[str, int | None]:
    """Extract process name and numeric PID from ss, netstat, or enriched lines."""
    pid_val: int | None = int(explicit_pid) if explicit_pid and explicit_pid.isdigit() else None

    proc_tag = re.search(r"\[proc:\s*([^\]]+)\]", line, re.IGNORECASE)
    if proc_tag:
        return proc_tag.group(1).strip(), pid_val

    ss_proc = re.search(r'\("([^"]+)"(?:,pid=(\d+))?', line)
    if ss_proc:
        if pid_val is None and ss_proc.group(2):
            pid_val = int(ss_proc.group(2))
        return ss_proc.group(1).strip(), pid_val

    netstat_proc = re.search(r"\b(\d+)/([^\s,\[]+)", line)
    if netstat_proc:
        if pid_val is None:
            pid_val = int(netstat_proc.group(1))
        return netstat_proc.group(2).strip(), pid_val

    return "", pid_val


def _parse_port_line(line: str) -> dict[str, Any] | None:
    """Parse a single line from Windows netstat -ano, Linux ss/netstat, nmap, or CSV."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    lower = stripped.lower()

    # Format 1: nmap text output e.g. "22/tcp open ssh OpenSSH 8.2"
    nmap_match = re.match(r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$", stripped, re.IGNORECASE)
    if nmap_match:
        return {
            "protocol": nmap_match.group(2).upper(),
            "address": "0.0.0.0",
            "port": int(nmap_match.group(1)),
            "state": "LISTENING",
            "listening": True,
            "pid": None,
            "service": nmap_match.group(3),
            "extra": (nmap_match.group(4) or "").strip(),
        }

    # Format 2: Windows `netstat -ano` (optionally enriched with `[proc: name]`)
    # Example TCP: "TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1128 [proc: svchost.exe]"
    # Example UDP: "UDP    0.0.0.0:5353   *:*                       2412 [proc: chrome.exe]"
    win_match = re.match(
        r"^(TCP|UDP)\s+(\S+:\d{1,5})\s+(\S+)\s+(?:([A-Z_0-9]+)\s+)?(\d+)(?:\s+\[proc:\s*([^\]]+)\])?$",
        stripped,
        re.IGNORECASE,
    )
    if win_match:
        proto = win_match.group(1).upper()
        hp = _split_host_port(win_match.group(2))
        if not hp:
            return None
        addr, port = hp
        raw_state = (win_match.group(4) or "").upper()
        pid = int(win_match.group(5))
        proc_name = (win_match.group(6) or "").strip()

        if proto == "UDP" and not raw_state:
            state = "LISTENING"
            listening = True
        else:
            state = raw_state or "UNKNOWN"
            listening = state in LISTENING_STATES

        service = proc_name or (PORT_RISKS[port].service if port in PORT_RISKS else OS_BASELINE_PORTS[port].service if port in OS_BASELINE_PORTS else f"pid:{pid}")
        return {
            "protocol": proto,
            "address": addr,
            "port": port,
            "state": state,
            "listening": listening,
            "pid": pid,
            "service": service,
            "extra": "",
        }

    # Format 3: Linux ss / netstat e.g. "tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=101,fd=6))"
    ss_match = re.search(
        r"\b(tcp6?|udp6?)\b\s+(?:(LISTEN|LISTENING|ESTAB|ESTABLISHED|TIME[-_]WAIT|CLOSE[-_]WAIT|FIN[-_]WAIT[-_]?\d|SYN[-_]SENT|SYN[-_]RECV|CLOSED|LAST[-_]ACK|UNCONN)\s+)?.*?\s(\S+:\d{1,5})\s+(\S+:\*|\S+:\d+|\*:\*)",
        stripped,
        re.IGNORECASE,
    )
    if ss_match:
        proto = ss_match.group(1).upper().replace("6", "")
        raw_state = (ss_match.group(2) or "").upper().replace("-", "_")
        hp = _split_host_port(ss_match.group(3))
        if not hp:
            return None
        addr, port = hp
        proc_name, pid_val = _extract_process_and_pid(stripped)
        if not raw_state:
            state = "LISTENING" if proto == "UDP" or "listen" in lower else "UNKNOWN"
        else:
            state = raw_state

        listening = state in LISTENING_STATES or (proto == "UDP" and state not in NON_LISTENING_TCP_STATES)
        fallback_svc = PORT_RISKS[port].service if port in PORT_RISKS else (OS_BASELINE_PORTS[port].service if port in OS_BASELINE_PORTS else "unknown")
        return {
            "protocol": proto,
            "address": addr,
            "port": port,
            "state": state,
            "listening": listening,
            "pid": pid_val,
            "service": proc_name or fallback_svc,
            "extra": "",
        }

    # Format 4: Simple CSV/space "0.0.0.0 3306 tcp mysql"
    csv_match = re.match(
        r"^([^,\s]+)[,\s]+(\d{1,5})[,\s]+(tcp|udp)(?:[,\s]+([^\s,]+))?$",
        lower,
    )
    if csv_match:
        return {
            "protocol": csv_match.group(3).upper(),
            "address": csv_match.group(1),
            "port": int(csv_match.group(2)),
            "state": "LISTENING",
            "listening": True,
            "pid": None,
            "service": csv_match.group(4) or "unknown",
            "extra": "",
        }

    return None


def _has_active_policy(policy: dict[str, Any] | None) -> bool:
    if not policy:
        return False
    return bool(policy.get("trusted_ports") or policy.get("expected_bindings") or policy.get("trusted_processes"))


def audit_ports(
    text: str,
    policy: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Audit open-port listings with state awareness, OS baselines, and policy matching."""
    findings: list[dict[str, Any]] = []
    parsed_ports: list[dict[str, Any]] = []
    stats = {
        "total_sockets": 0,
        "listening_sockets": 0,
        "ignored_non_listening": 0,
        "baseline_allowed": 0,
        "unexpected_services": 0,
    }
    policy_active = _has_active_policy(policy)

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        parsed = _parse_port_line(raw_line)
        if not parsed:
            continue

        stats["total_sockets"] += 1
        parsed["line"] = idx

        # Ignore closed / transient TCP states so they do not pollute findings or score
        if not parsed["listening"]:
            parsed["policy_status"] = "ignored_transient"
            stats["ignored_non_listening"] += 1
            parsed_ports.append(parsed)
            continue

        stats["listening_sockets"] += 1
        port = parsed["port"]
        addr = parsed["address"].lower()
        is_localhost = addr in LOCALHOST_BINDINGS
        is_wildcard = addr in WILDCARD_BINDINGS

        # 1. Check user-defined policy allowlist / expected bindings first
        allowed, reason = match_policy_for_socket(port, parsed["protocol"], parsed["address"], parsed["service"], policy)
        if allowed:
            parsed["policy_status"] = "baseline"
            parsed["policy_reason"] = reason
            stats["baseline_allowed"] += 1
            parsed_ports.append(parsed)
            findings.append(
                _make_finding(
                    finding_id=f"ports-baseline-{port}-{idx}",
                    category="ports",
                    severity="info",
                    title_en=f"BASELINE / ALLOWED: {parsed['service']} ({parsed['address']}:{port}/{parsed['protocol']})",
                    title_ar=f"مصرّح به (BASELINE / ALLOWED): {parsed['service']} ({parsed['address']}:{port}/{parsed['protocol']})",
                    description_en=f"Matches local allowlist policy: {reason}.",
                    description_ar=f"يطابق سياسة السماح المحلية المعتمدة: {reason}.",
                    remediation_en="No action needed unless this service is no longer required.",
                    remediation_ar="لا يلزم إجراء ما لم تعد هذه الخدمة مطلوبة.",
                    evidence=raw_line.strip(),
                    line_number=idx,
                    policy_status="baseline",
                )
            )
            continue

        # 2. Localhost loopback listeners are safe from external network exposure
        if is_localhost:
            parsed["policy_status"] = "localhost"
            parsed_ports.append(parsed)
            continue

        # 3. Common OS / LAN baseline services (mDNS, LLMNR, WS-Discovery, NTP, IPsec)
        if port in OS_BASELINE_PORTS:
            base = OS_BASELINE_PORTS[port]
            parsed["policy_status"] = "os_baseline"
            stats["baseline_allowed"] += 1
            parsed_ports.append(parsed)
            findings.append(
                _make_finding(
                    finding_id=f"ports-os-baseline-{port}-{idx}",
                    category="ports",
                    severity="info",
                    title_en=f"{base.title_en} ({parsed['address']}:{port})",
                    title_ar=f"{base.title_ar} ({parsed['address']}:{port})",
                    description_en=base.note_en,
                    description_ar=base.note_ar,
                    remediation_en="Verify perimeter firewall blocks external access; informational OS baseline.",
                    remediation_ar="تأكد من حجب المنفذ على بوابة الشبكة الخارجية؛ خدمة نظام قياسية (معلوماتي).",
                    evidence=raw_line.strip(),
                    line_number=idx,
                    policy_status="os_baseline",
                )
            )
            continue

        # 4. Windows / OS dynamic RPC ephemeral range (49152-65535)
        if DYNAMIC_RPC_PORT_RANGE[0] <= port <= DYNAMIC_RPC_PORT_RANGE[1]:
            parsed["policy_status"] = "os_baseline"
            stats["baseline_allowed"] += 1
            parsed_ports.append(parsed)
            findings.append(
                _make_finding(
                    finding_id=f"ports-dynamic-rpc-{port}-{idx}",
                    category="ports",
                    severity="info",
                    title_en=f"OS Dynamic / Ephemeral RPC Port ({parsed['service']} on {parsed['address']}:{port})",
                    title_ar=f"منفذ RPC ديناميكي للنظام ({parsed['service']} على {parsed['address']}:{port})",
                    description_en="Ports 49152-65535 are standard OS dynamic/ephemeral RPC allocations.",
                    description_ar="المنافذ 49152-65535 تُستخدم ديناميكياً من نظام التشغيل لخدمات RPC والاتصالات المؤقتة.",
                    remediation_en="Ensure host/perimeter firewall restricts external inbound access to dynamic RPC ports.",
                    remediation_ar="تأكد من تقييد الوصول الخارجي لمنافذ RPC الديناميكية عبر الجدار الناري.",
                    evidence=raw_line.strip(),
                    line_number=idx,
                    policy_status="os_baseline",
                )
            )
            continue

        # 5. Known risky / exposed ports
        if port in PORT_RISKS:
            parsed["policy_status"] = "unexpected"
            stats["unexpected_services"] += 1
            parsed_ports.append(parsed)
            sev = PORT_RISKS[port].severity
            if is_wildcard and sev == "low":
                sev = "medium"
            findings.append(
                _finding_from_port_risk(
                    port,
                    category="ports",
                    evidence=raw_line.strip(),
                    line_number=idx,
                    binding=parsed["address"],
                    severity_override=sev,
                    policy_status="unexpected",
                )
            )
            continue

        # 6. Any other non-localhost listening port outside policy
        parsed["policy_status"] = "unexpected" if policy_active else ("wildcard" if is_wildcard else "non_local")
        parsed_ports.append(parsed)

        if policy_active:
            stats["unexpected_services"] += 1
            sev = "high" if is_wildcard else "medium"
            findings.append(
                _make_finding(
                    finding_id=f"ports-unexpected-{port}-{idx}",
                    category="ports",
                    severity=sev,
                    title_en=f"Unexpected Listening Service '{parsed['service']}' Outside Policy ({parsed['address']}:{port}/{parsed['protocol']})",
                    title_ar=f"خدمة استماع غير متوقعة خارج السياسة '{parsed['service']}' ({parsed['address']}:{port}/{parsed['protocol']})",
                    description_en="Active listening port is not in policy.json allowlist or OS baseline.",
                    description_ar="منفذ الاستماع النشط غير مدرج في قائمة السماح (policy.json) ولا ضمن خدمات النظام الأساسية.",
                    remediation_en="Verify the owning process, stop unnecessary listeners, or add to policy.json if authorized.",
                    remediation_ar="تحقق من العملية المالكة للمنفذ، أو أوقف الخدمة غير الضرورية، أو أضفها لسياسة السماح إذا كانت مصرحاً بها.",
                    evidence=raw_line.strip(),
                    line_number=idx,
                    policy_status="unexpected",
                )
            )
        elif is_wildcard:
            findings.append(
                _make_finding(
                    finding_id=f"ports-wildcard-{port}-{idx}",
                    category="ports",
                    severity="low",
                    title_en=f"Service '{parsed['service']}' Bound to Wildcard Interface ({parsed['address']}:{port})",
                    title_ar=f"الخدمة '{parsed['service']}' تستمع على جميع الواجهات ({parsed['address']}:{port})",
                    description_en="Binding services to 0.0.0.0 or :: exposes them on all network interfaces.",
                    description_ar="الاستماع على 0.0.0.0 أو :: يجعل الخدمة متاحة عبر جميع واجهات الشبكة.",
                    remediation_en="Bind internal services to 127.0.0.1 or a dedicated management interface.",
                    remediation_ar="اربط الخدمات الداخلية بالعنوان 127.0.0.1 أو بواجهة الشبكة الداخلية المخصصة.",
                    evidence=raw_line.strip(),
                    line_number=idx,
                )
            )

    return findings, parsed_ports, stats


_CONFIG_RULES: list[dict[str, Any]] = [
    {
        "id": "cfg-ssh-root-login",
        "pattern": re.compile(r"^\s*PermitRootLogin\s+yes\b", re.IGNORECASE),
        "severity": "critical",
        "title_en": "SSH Root Login Enabled (PermitRootLogin yes)",
        "title_ar": "السماح بتسجيل دخول root عبر SSH مفعّل",
        "description_en": "Allowing direct root login via SSH gives attackers a known high-privilege target.",
        "description_ar": "السماح بالدخول المباشر بحساب root عبر SSH يمنح المهاجمين هدفاً ذا صلاحيات كاملة.",
        "remediation_en": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and use sudo from a standard account.",
        "remediation_ar": "اضبط 'PermitRootLogin no' في /etc/ssh/sshd_config واستخدم sudo من حساب عادي.",
        "command_hint": "PermitRootLogin no",
    },
    {
        "id": "cfg-ssh-password-auth",
        "pattern": re.compile(r"^\s*PasswordAuthentication\s+yes\b", re.IGNORECASE),
        "severity": "medium",
        "title_en": "SSH Password Authentication Enabled",
        "title_ar": "المصادقة بكلمة المرور في SSH مفعّلة",
        "description_en": "Password-based SSH authentication is vulnerable to brute-force and credential stuffing.",
        "description_ar": "المصادقة بكلمات المرور في SSH عرضة لهجمات التخمين.",
        "remediation_en": "Configure SSH key pairs and set 'PasswordAuthentication no' in sshd_config.",
        "remediation_ar": "فعّل مفاتيح SSH واضبط 'PasswordAuthentication no' في sshd_config.",
        "command_hint": "PasswordAuthentication no",
    },
    {
        "id": "cfg-ssh-empty-passwords",
        "pattern": re.compile(r"^\s*PermitEmptyPasswords\s+yes\b", re.IGNORECASE),
        "severity": "critical",
        "title_en": "SSH Permits Empty Passwords",
        "title_ar": "SSH يسمح بكلمات مرور فارغة",
        "description_en": "Accounts without passwords can authenticate remotely without credentials.",
        "description_ar": "يمكن للحسابات التي لا تملك كلمة مرور تسجيل الدخول عن بُعد.",
        "remediation_en": "Immediately set 'PermitEmptyPasswords no' and restart sshd.",
        "remediation_ar": "اضبط 'PermitEmptyPasswords no' فوراً وأعد تشغيل خدمة SSH.",
        "command_hint": "PermitEmptyPasswords no",
    },
    {
        "id": "cfg-ssh-protocol-1",
        "pattern": re.compile(r"^\s*Protocol\s+1\b", re.IGNORECASE),
        "severity": "high",
        "title_en": "Legacy SSH Protocol 1 Configured",
        "title_ar": "استخدام بروتوكول SSH الإصدار 1 القديم",
        "description_en": "SSHv1 has known cryptographic flaws and lacks modern integrity protections.",
        "description_ar": "بروتوكول SSHv1 يعاني من ثغرات تشفير معروفة ويفتقر للحماية الحديثة.",
        "remediation_en": "Enforce 'Protocol 2' or upgrade OpenSSH to a supported version.",
        "remediation_ar": "افرض استخدام 'Protocol 2' وحدّث OpenSSH إلى إصدار مدعوم.",
        "command_hint": "Protocol 2",
    },
    {
        "id": "cfg-cisco-enable-password",
        "pattern": re.compile(r"^\s*enable\s+password\b", re.IGNORECASE),
        "severity": "high",
        "title_en": "Weak 'enable password' Used Instead of 'enable secret'",
        "title_ar": "استخدام 'enable password' الضعيف بدلاً من 'enable secret'",
        "description_en": "'enable password' stores credentials in plaintext or reversible Type 7 obfuscation.",
        "description_ar": "أمر 'enable password' يخزن كلمة المرور بشكل غير آمن أو بتشفير قابل للعكس.",
        "remediation_en": "Remove 'enable password' and configure 'enable secret' (SHA-256/scrypt).",
        "remediation_ar": "احذف 'enable password' واستخدم 'enable secret' مع تشفير قوي.",
        "command_hint": "no enable password\nenable algorithm-type scrypt secret <STRONG_SECRET>",
    },
    {
        "id": "cfg-snmp-default-community",
        "pattern": re.compile(r"^\s*snmp-server\s+community\s+(public|private)\b", re.IGNORECASE),
        "severity": "critical",
        "title_en": "Default SNMPv1/v2 Community String ('public'/'private')",
        "title_ar": "استخدام سلسلة SNMP الافتراضية ('public' أو 'private')",
        "description_en": "Default SNMP community strings allow unauthorized device telemetry reads or config changes.",
        "description_ar": "السلاسل الافتراضية تسمح بالوصول غير المصرح به لمعلومات الجهاز أو تعديل إعداداته.",
        "remediation_en": "Remove default community strings and migrate to SNMPv3 with authPriv.",
        "remediation_ar": "احذف السلاسل الافتراضية وانتقل إلى SNMPv3 مع المصادقة والتشفير.",
        "command_hint": "no snmp-server community public\nno snmp-server community private",
    },
    {
        "id": "cfg-router-http-server",
        "pattern": re.compile(r"^\s*ip\s+http\s+server\b", re.IGNORECASE),
        "severity": "high",
        "title_en": "Unencrypted Router HTTP Management Enabled",
        "title_ar": "تفعيل واجهة إدارة HTTP غير المشفرة على الموجه",
        "description_en": "Unencrypted HTTP management exposes administrator sessions and device configs.",
        "description_ar": "إدارة الموجه عبر HTTP غير المشفر تعرض جلسات المسؤول والإعدادات للاعتراض.",
        "remediation_en": "Disable 'ip http server' and enable 'ip http secure-server' with TLS.",
        "remediation_ar": "عطّل 'ip http server' وفعّل 'ip http secure-server' عبر TLS.",
        "command_hint": "no ip http server\nip http secure-server",
    },
    {
        "id": "cfg-vty-telnet",
        "pattern": re.compile(r"^\s*transport\s+input\s+(?:.*\btelnet\b|all)\b", re.IGNORECASE),
        "severity": "critical",
        "title_en": "VTY Lines Permit Insecure Telnet Transport",
        "title_ar": "خطوط الإدارة VTY تسمح ببروتوكول Telnet غير الآمن",
        "description_en": "Permitting Telnet or 'all' on VTY lines exposes router CLI credentials in cleartext.",
        "description_ar": "السماح بـ Telnet أو 'all' على خطوط VTY يعرّض بيانات دخول الموجه للخطر.",
        "remediation_en": "Restrict VTY lines to SSH only using 'transport input ssh'.",
        "remediation_ar": "اقصر خطوط VTY على SSH فقط عبر الأمر 'transport input ssh'.",
        "command_hint": "line vty 0 4\n transport input ssh",
    },
    {
        "id": "cfg-smbv1",
        "pattern": re.compile(r"\bsmbv1\b.*?(enabled|true|yes)|min\s+protocol\s*=\s*nt1\b", re.IGNORECASE),
        "severity": "critical",
        "title_en": "Legacy SMBv1 Protocol Enabled",
        "title_ar": "تفعيل بروتوكول SMBv1 القديم والخطير",
        "description_en": "SMBv1 lacks modern security controls and is associated with severe network worms.",
        "description_ar": "بروتوكول SMBv1 قديم وغير آمن ويرتبط بثغرات انتشار خطيرة في الشبكات.",
        "remediation_en": "Disable SMBv1 across hosts and require SMBv2/SMBv3 with signing.",
        "remediation_ar": "عطّل SMBv1 على جميع الأجهزة وافرض استخدام SMBv2/SMBv3 مع التوقيع.",
        "command_hint": "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
    },
    {
        "id": "cfg-tls-legacy",
        "pattern": re.compile(r"\b(sslv3|tlsv1\.0|tlsv1\.1|tls\s*1\.0|tls\s*1\.1)\b", re.IGNORECASE),
        "severity": "high",
        "title_en": "Deprecated SSL/TLS Protocol Version Enabled",
        "title_ar": "استخدام إصدار قديم وغير آمن من SSL/TLS",
        "description_en": "SSLv3, TLS 1.0, and TLS 1.1 are deprecated and susceptible to downgrade/padding attacks.",
        "description_ar": "إصدارات SSLv3 وTLS 1.0 وTLS 1.1 متوقفة أمنياً وعرضة لهجمات خفض التشفير.",
        "remediation_en": "Allow only TLSv1.2 and TLSv1.3 with strong AEAD cipher suites.",
        "remediation_ar": "اسمح فقط بإصداري TLS 1.2 وTLS 1.3 مع خوارزميات تشفير حديثة.",
        "command_hint": "ssl_protocols TLSv1.2 TLSv1.3;",
    },
]


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", version_str)
    return tuple(int(p) for p in parts[:3])


def _audit_software_inventory_json(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings

    items = data if isinstance(data, list) else data.get("devices", []) if isinstance(data, dict) else []
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        device_name = str(item.get("device") or item.get("host") or f"Device #{idx}")
        software = str(item.get("software") or item.get("package") or item.get("os") or "")
        version = str(item.get("version") or "")
        ver_tuple = _parse_version_tuple(version)
        soft_lower = software.lower()

        if "openssl" in soft_lower and ver_tuple and ver_tuple < (3, 0, 0):
            findings.append(
                _make_finding(
                    finding_id=f"cfg-inv-openssl-{idx}",
                    category="config",
                    severity="high",
                    title_en=f"Outdated OpenSSL ({version}) on {device_name}",
                    title_ar=f"إصدار OpenSSL قديم ({version}) على {device_name}",
                    description_en="OpenSSL versions below 3.0 have reached End-of-Life for community support.",
                    description_ar="إصدارات OpenSSL الأقدم من 3.0 انتهى دعمها الأمني الرسمي.",
                    remediation_en="Upgrade OpenSSL to a supported 3.x LTS release and patch dependent services.",
                    remediation_ar="قم بترقية OpenSSL إلى إصدار 3.x LTS مدعوم وتحديث الخدمات المعتمدة عليه.",
                    evidence=json.dumps(item),
                )
            )
        if "openssh" in soft_lower and ver_tuple and ver_tuple < (8, 9, 0):
            findings.append(
                _make_finding(
                    finding_id=f"cfg-inv-openssh-{idx}",
                    category="config",
                    severity="medium",
                    title_en=f"Older OpenSSH Version ({version}) on {device_name}",
                    title_ar=f"إصدار OpenSSH قديم ({version}) على {device_name}",
                    description_en="Legacy OpenSSH releases miss recent security hardening and security patches.",
                    description_ar="إصدارات OpenSSH القديمة تفتقد لتحديثات الأمان والتحصين الحديثة.",
                    remediation_en="Upgrade OpenSSH packages via vendor security repositories.",
                    remediation_ar="حدّث حزمة OpenSSH عبر مستودعات الأمان الرسمية للنظام.",
                    evidence=json.dumps(item),
                )
            )
        if item.get("smbv1") is True or "smbv1" in str(item.get("features", "")).lower():
            findings.append(
                _make_finding(
                    finding_id=f"cfg-inv-smb-{idx}",
                    category="config",
                    severity="critical",
                    title_en=f"SMBv1 Enabled on {device_name}",
                    title_ar=f"بروتوكول SMBv1 مفعّل على {device_name}",
                    description_en="Legacy SMBv1 increases lateral movement and ransomware exposure.",
                    description_ar="بروتوكول SMBv1 يزيد من مخاطر الحركة الجانبية والبرمجيات الضارة.",
                    remediation_en="Disable SMBv1 and enforce SMBv3 encryption.",
                    remediation_ar="عطّل SMBv1 وافرض استخدام SMBv3 المشفر.",
                    evidence=json.dumps(item),
                )
            )
    return findings


def audit_device_config(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Audit SSH, router/switch configs, and JSON device inventory snippets."""
    findings: list[dict[str, Any]] = []
    parsed_items: list[dict[str, Any]] = []

    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            json.loads(stripped)
            return _audit_software_inventory_json(stripped), parsed_items
        except json.JSONDecodeError:
            pass

    has_cisco_context = "hostname " in text.lower() or "line vty" in text.lower()
    has_pw_encryption = "service password-encryption" in text.lower()

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        for rule in _CONFIG_RULES:
            if rule["pattern"].search(line):
                parsed_items.append({"line": idx, "rule_id": rule["id"], "snippet": line})
                findings.append(
                    _make_finding(
                        finding_id=f"{rule['id']}-{idx}",
                        category="config",
                        severity=rule["severity"],
                        title_en=rule["title_en"],
                        title_ar=rule["title_ar"],
                        description_en=rule["description_en"],
                        description_ar=rule["description_ar"],
                        remediation_en=rule["remediation_en"],
                        remediation_ar=rule["remediation_ar"],
                        evidence=line,
                        line_number=idx,
                        command_hint=rule.get("command_hint", ""),
                    )
                )

    if has_cisco_context and not has_pw_encryption:
        findings.append(
            _make_finding(
                finding_id="cfg-cisco-no-pw-encryption",
                category="config",
                severity="medium",
                title_en="Cisco 'service password-encryption' Not Detected",
                title_ar="أمر تشفير كلمات المرور 'service password-encryption' غير مفعّل",
                description_en="Without 'service password-encryption', line and user passwords appear in plaintext in configs.",
                description_ar="بدون تفعيل هذا الأمر تظهر كلمات المرور كنص واضح داخل ملفات إعدادات الموجه.",
                remediation_en="Enable 'service password-encryption' and prefer Type 8/9 secrets.",
                remediation_ar="فعّل 'service password-encryption' واستخدم كلمات مرور سرية مشفرة.",
                evidence="Router configuration missing 'service password-encryption'",
                command_hint="service password-encryption",
            )
        )

    return findings, parsed_items


def audit_logs(text: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Audit auth.log, UFW firewall logs, and HTTP access logs for suspicious defensive indicators."""
    findings: list[dict[str, Any]] = []
    failed_ips: Counter[str] = Counter()
    targeted_users: Counter[str] = Counter()
    blocked_ips: Counter[str] = Counter()
    blocked_ports: Counter[int] = Counter()
    http_auth_failures: Counter[str] = Counter()

    total_events = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        total_events += 1

        ssh_fail = re.search(
            r"(?:Failed password|Invalid user|authentication failure).*?(?:for\s+(?:invalid user\s+)?(\S+)\s+)?from\s+(\d{1,3}(?:\.\d{1,3}){3})",
            line,
            re.IGNORECASE,
        )
        if ssh_fail:
            user = ssh_fail.group(1) or "unknown"
            ip = ssh_fail.group(2)
            failed_ips[ip] += 1
            targeted_users[user] += 1
            continue

        if "UFW BLOCK" in line or "DPT=" in line:
            src_m = re.search(r"\bSRC=(\d{1,3}(?:\.\d{1,3}){3})", line)
            dpt_m = re.search(r"\bDPT=(\d{1,5})", line)
            if src_m:
                blocked_ips[src_m.group(1)] += 1
            if dpt_m:
                blocked_ports[int(dpt_m.group(1))] += 1
            continue

        http_m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+.*\"\s+(401|403)\s+", line)
        if http_m:
            http_auth_failures[http_m.group(1)] += 1

    for ip, count in failed_ips.most_common(10):
        if count >= 5:
            sev = "critical" if count >= 15 else "high"
            findings.append(
                _make_finding(
                    finding_id=f"logs-bruteforce-{ip}",
                    category="logs",
                    severity=sev,
                    title_en=f"Repeated Authentication Failures from {ip} ({count} attempts)",
                    title_ar=f"محاولات دخول فاشلة متكررة من {ip} ({count} محاولة)",
                    description_en="High-frequency failed logins from a single IP indicate automated credential brute-force activity.",
                    description_ar="تكرار فشل تسجيل الدخول من عنوان IP واحد يشير إلى محاولات تخمين آلية.",
                    remediation_en="Block or rate-limit the source IP via firewall/Fail2Ban and enforce SSH key authentication.",
                    remediation_ar="احجب أو قيّد معدل الطلبات لهذا العنوان عبر الجدار الناري أو Fail2Ban وفعّل مفاتيح SSH.",
                    evidence=f"Source IP {ip}: {count} failed authentication events",
                    command_hint=f"sudo ufw insert 1 deny from {ip} to any",
                )
            )
        elif count >= 2:
            findings.append(
                _make_finding(
                    finding_id=f"logs-authwarn-{ip}",
                    category="logs",
                    severity="low",
                    title_en=f"Multiple Failed Logins from {ip} ({count} attempts)",
                    title_ar=f"عدة محاولات دخول فاشلة من {ip} ({count} محاولات)",
                    description_en="Monitor source IP for repeated login failures.",
                    description_ar="يُنصح بمراقبة هذا العنوان تحسباً لاستمرار محاولات الدخول الفاشلة.",
                    remediation_en="Verify whether the source belongs to an authorized user and enable MFA/Fail2Ban.",
                    remediation_ar="تحقق مما إذا كان المصدر لمستخدم مخوّل وفعّل المصادقة الثنائية.",
                    evidence=f"Source IP {ip}: {count} failed login events",
                )
            )

    if "root" in targeted_users and targeted_users["root"] >= 3:
        findings.append(
            _make_finding(
                finding_id="logs-root-targeted",
                category="logs",
                severity="high",
                title_en=f"Privileged 'root' Account Targeted ({targeted_users['root']} failed attempts)",
                title_ar=f"استهداف حساب 'root' ذي الصلاحيات العليا ({targeted_users['root']} محاولات)",
                description_en="Attackers frequently target default privileged accounts such as root or admin.",
                description_ar="غالباً ما تستهدف المحاولات الآلية الحسابات الافتراضية ذات الصلاحيات العليا مثل root.",
                remediation_en="Ensure PermitRootLogin is disabled and monitor privileged access logs.",
                remediation_ar="تأكد من تعطيل PermitRootLogin وراقب سجلات الوصول للحسابات الإدارية.",
                evidence=f"Targeted account 'root': {targeted_users['root']} hits",
                command_hint="PermitRootLogin no",
            )
        )

    for ip, count in blocked_ips.most_common(5):
        if count >= 4:
            findings.append(
                _make_finding(
                    finding_id=f"logs-port-probe-{ip}",
                    category="logs",
                    severity="medium",
                    title_en=f"Repeated Blocked Connection Attempts from {ip} ({count} drops)",
                    title_ar=f"محاولات اتصال محجوبة متكررة من {ip} ({count} حجب)",
                    description_en="Firewall logs show repeated dropped packets from this source IP across closed ports.",
                    description_ar="تُظهر سجلات الجدار الناري تكرار حجب حزم واردة من هذا العنوان على منافذ مغلقة.",
                    remediation_en="Keep perimeter deny rules active and consider temporary blocklisting at the edge.",
                    remediation_ar="حافظ على تفعيل قواعد المنع وفكّر في حجب العنوان مؤقتاً على مستوى بوابة الشبكة.",
                    evidence=f"UFW/Firewall drops from {ip}: {count} events",
                    command_hint=f"sudo ufw insert 1 deny from {ip}",
                )
            )

    for ip, count in http_auth_failures.most_common(5):
        if count >= 5:
            findings.append(
                _make_finding(
                    finding_id=f"logs-http-auth-{ip}",
                    category="logs",
                    severity="medium",
                    title_en=f"HTTP 401/403 Spike from {ip} ({count} responses)",
                    title_ar=f"ارتفاع أخطاء HTTP 401/403 من {ip} ({count} استجابة)",
                    description_en="Repeated unauthorized web requests suggest automated directory or credential probing.",
                    description_ar="تكرار طلبات الويب غير المصرح بها يشير إلى محاولات فحص آلي للمسارات أو الدخول.",
                    remediation_en="Apply WAF/Nginx rate limiting (limit_req) and review exposed admin endpoints.",
                    remediation_ar="فعّل تحديد معدل الطلبات (rate limiting) وراجع حماية لوحات التحكم.",
                    evidence=f"HTTP 401/403 count for {ip}: {count}",
                )
            )

    log_stats = {
        "total_lines": total_events,
        "failed_auth_total": sum(failed_ips.values()),
        "blocked_packets_total": sum(blocked_ips.values()),
        "top_failed_ips": [{"ip": ip, "count": c} for ip, c in failed_ips.most_common(5)],
        "top_targeted_users": [{"user": u, "count": c} for u, c in targeted_users.most_common(5)],
        "top_blocked_ports": [{"port": p, "count": c} for p, c in blocked_ports.most_common(5)],
    }
    return findings, log_stats


def _calculate_score(findings: list[dict[str, Any]]) -> int:
    """Calculate 0-100 posture score using per-severity penalty caps."""
    tier_penalties: dict[str, int] = {sev: 0 for sev in SEVERITY_WEIGHTS}
    for f in findings:
        sev = f.get("severity", "info")
        tier_penalties[sev] = tier_penalties.get(sev, 0) + SEVERITY_WEIGHTS.get(sev, 0)

    total_penalty = 0
    for sev, raw_pen in tier_penalties.items():
        cap = SEVERITY_PENALTY_CAPS.get(sev, 100)
        total_penalty += min(raw_pen, cap)

    return max(0, min(100, 100 - total_penalty))


def _listening_socket_key(sock: dict[str, Any]) -> str:
    return f"{sock.get('protocol', 'TCP')}:{sock.get('port')}:{sock.get('address', '*')}"


def compute_audit_diff(current_report: dict[str, Any], previous_entry: dict[str, Any] | None) -> dict[str, Any] | None:
    """Compare current audit against the previous saved audit entry for drift detection."""
    if not previous_entry or not isinstance(previous_entry.get("report"), dict):
        return None

    prev_report = previous_entry["report"]

    curr_listening = {
        _listening_socket_key(p): p
        for p in current_report.get("parsed_ports", [])
        if p.get("listening")
    }
    prev_listening = {
        _listening_socket_key(p): p
        for p in prev_report.get("parsed_ports", [])
        if p.get("listening")
    }

    newly_opened = [curr_listening[k] for k in sorted(curr_listening.keys() - prev_listening.keys())]
    closed = [prev_listening[k] for k in sorted(prev_listening.keys() - curr_listening.keys())]

    curr_finding_titles = {f.get("title_en") for f in current_report.get("findings", []) if f.get("severity") != "info"}
    prev_finding_titles = {f.get("title_en") for f in prev_report.get("findings", []) if f.get("severity") != "info"}

    return {
        "previous_audit_id": previous_entry.get("id", ""),
        "previous_audit_name": previous_entry.get("name", ""),
        "previous_timestamp": previous_entry.get("timestamp", ""),
        "previous_score": prev_report.get("score", 100),
        "score_delta": current_report.get("score", 100) - prev_report.get("score", 100),
        "newly_opened_ports": newly_opened,
        "closed_ports": closed,
        "new_findings_count": len(curr_finding_titles - prev_finding_titles),
        "resolved_findings_count": len(prev_finding_titles - curr_finding_titles),
    }


def run_audit(
    text: str,
    mode: str = "auto",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run defensive security audit against user-provided network configs, ports, or logs."""
    cleaned = (text or "").strip()
    selected_mode = mode if mode in SUPPORTED_MODES else "auto"
    effective_mode = detect_input_type(cleaned) if selected_mode == "auto" else selected_mode

    if not cleaned:
        return {
            "mode_requested": selected_mode,
            "mode_detected": effective_mode,
            "score": 100,
            "grade": "A",
            "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "findings": [],
            "parsed_rules": [],
            "parsed_ports": [],
            "socket_stats": {},
            "parsed_configs": [],
            "log_stats": {},
        }

    findings: list[dict[str, Any]] = []
    parsed_rules: list[dict[str, Any]] = []
    parsed_ports: list[dict[str, Any]] = []
    socket_stats: dict[str, int] = {}
    parsed_configs: list[dict[str, Any]] = []
    log_stats: dict[str, Any] = {}

    if effective_mode in ("firewall", "combined"):
        fw_findings, parsed_rules = audit_firewall(cleaned)
        findings.extend(fw_findings)

    if effective_mode in ("ports", "combined"):
        port_findings, parsed_ports, socket_stats = audit_ports(cleaned, policy=policy)
        findings.extend(port_findings)

    if effective_mode in ("config", "combined"):
        cfg_findings, parsed_configs = audit_device_config(cleaned)
        findings.extend(cfg_findings)

    if effective_mode in ("logs", "combined"):
        log_findings, log_stats = audit_logs(cleaned)
        findings.extend(log_findings)

    findings.sort(key=lambda item: (_SEVERITY_ORDER.get(item["severity"], 9), item.get("line_number") or 0))

    summary = {
        "total": len(findings),
        "critical": sum(1 for f in findings if f["severity"] == "critical"),
        "high": sum(1 for f in findings if f["severity"] == "high"),
        "medium": sum(1 for f in findings if f["severity"] == "medium"),
        "low": sum(1 for f in findings if f["severity"] == "low"),
        "info": sum(1 for f in findings if f["severity"] == "info"),
    }

    score = _calculate_score(findings)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return {
        "mode_requested": selected_mode,
        "mode_detected": effective_mode,
        "score": score,
        "grade": grade,
        "summary": summary,
        "findings": findings,
        "parsed_rules": parsed_rules,
        "parsed_ports": parsed_ports,
        "socket_stats": socket_stats,
        "parsed_configs": parsed_configs,
        "log_stats": log_stats,
    }
