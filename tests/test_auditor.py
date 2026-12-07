"""Unit and HTTP API integration tests for NetShield Auditor."""

from __future__ import annotations

import email.message
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import server as app_server
from auditor import compute_audit_diff, detect_input_type, load_policy, run_audit, save_policy
from auditor.collector import _enrich_windows_netstat
from auditor.samples import SAMPLES


class AuditorEngineTests(unittest.TestCase):
    def test_empty_input_returns_clean_baseline(self) -> None:
        report = run_audit("   \n  ")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["summary"]["total"], 0)

    def test_detect_input_type(self) -> None:
        self.assertEqual(detect_input_type("Status: active\n22/tcp ALLOW IN Anywhere"), "firewall")
        self.assertEqual(detect_input_type("tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*"), "ports")
        self.assertEqual(detect_input_type("TCP 0.0.0.0:135 0.0.0.0:0 LISTENING 1128"), "ports")
        self.assertEqual(detect_input_type("PermitRootLogin yes\nPasswordAuthentication yes"), "config")
        self.assertEqual(
            detect_input_type("Dec 07 14:11:02 gw sshd[1]: Failed password for root from 203.0.113.5 port 22"),
            "logs",
        )

    def test_firewall_audit_flags_permissive_rules(self) -> None:
        rules = "\n".join(
            [
                "Default: allow (incoming), allow (outgoing)",
                "22/tcp ALLOW IN 10.0.0.0/24",
                "445/tcp ALLOW IN Anywhere",
                "3389/tcp ALLOW IN 0.0.0.0/0",
            ]
        )
        report = run_audit(rules, mode="firewall")
        titles = [f["title_en"] for f in report["findings"]]
        self.assertTrue(any("Default Incoming Policy is ALLOW" in t for t in titles))
        self.assertTrue(any("445/TCP" in t for t in titles))
        self.assertTrue(any("3389/TCP" in t for t in titles))
        self.assertFalse(any("Port 22/TCP" in t for t in titles))

    def test_ports_audit_ignores_non_listening_and_os_baselines(self) -> None:
        netstat_text = "\n".join(
            [
                "  TCP    0.0.0.0:49664          0.0.0.0:0              LISTENING       700 [proc: svchost.exe]",
                "  UDP    0.0.0.0:5353           *:*                                    2412 [proc: chrome.exe]",
                "  UDP    0.0.0.0:5355           *:*                                    1100 [proc: svchost.exe]",
                "  UDP    0.0.0.0:3702           *:*                                    1100 [proc: svchost.exe]",
                "  UDP    0.0.0.0:123            *:*                                    1100 [proc: svchost.exe]",
                "  UDP    0.0.0.0:500            *:*                                    1100 [proc: svchost.exe]",
                "  UDP    0.0.0.0:4500           *:*                                    1100 [proc: svchost.exe]",
                "  TCP    192.168.1.5:55001      142.250.74.14:443      TIME_WAIT       0",
                "  TCP    192.168.1.5:55002      142.250.74.14:443      FIN_WAIT_1      0",
                "  TCP    192.168.1.5:55003      142.250.74.14:443      SYN_SENT        1200",
                "  TCP    192.168.1.5:55004      142.250.74.14:443      CLOSED          0",
                "  TCP    127.0.0.1:6379         0.0.0.0:0              LISTENING       901 [proc: redis-server]",
            ]
        )
        report = run_audit(netstat_text, mode="ports")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["socket_stats"]["ignored_non_listening"], 4)
        self.assertEqual(report["socket_stats"]["listening_sockets"], 8)
        self.assertEqual(report["summary"]["critical"], 0)
        self.assertEqual(report["summary"]["high"], 0)
        self.assertGreaterEqual(report["summary"]["info"], 7)

    def test_low_severity_cap_prevents_score_collapse(self) -> None:
        # 20 non-catalog wildcard ports -> 20 LOW findings, but LOW penalty is capped at 12
        lines = [f"tcp LISTEN 0 128 0.0.0.0:{8000 + i} 0.0.0.0:* users:((\"app{i}\",pid={100 + i},fd=3))" for i in range(20)]
        report = run_audit("\n".join(lines), mode="ports")
        self.assertEqual(report["summary"]["low"], 20)
        self.assertEqual(report["score"], 88)
        self.assertEqual(report["grade"], "B")

    def test_policy_allowlist_marks_baseline_and_flags_unexpected(self) -> None:
        policy = {
            "trusted_ports": [8080],
            "trusted_processes": ["caddy.exe"],
            "expected_bindings": [
                {"port": 8765, "protocol": "TCP", "address": "127.0.0.1", "process": "python.exe", "note": "App UI"}
            ],
        }
        lines = "\n".join(
            [
                "TCP    127.0.0.1:8765    0.0.0.0:0    LISTENING    9001 [proc: python.exe]",
                "TCP    0.0.0.0:8080      0.0.0.0:0    LISTENING    9002 [proc: caddy.exe]",
                "TCP    0.0.0.0:9191      0.0.0.0:0    LISTENING    9003 [proc: unknown_svc.exe]",
            ]
        )
        report = run_audit(lines, mode="ports", policy=policy)
        statuses = {p["port"]: p["policy_status"] for p in report["parsed_ports"]}
        self.assertEqual(statuses[8765], "baseline")
        self.assertEqual(statuses[8080], "baseline")
        self.assertEqual(statuses[9191], "unexpected")
        self.assertTrue(any("BASELINE / ALLOWED" in f["title_en"] for f in report["findings"]))
        self.assertTrue(any("Unexpected Listening Service" in f["title_en"] for f in report["findings"]))

    def test_audit_diff_detects_opened_closed_and_score_delta(self) -> None:
        prev_report = run_audit("TCP 127.0.0.1:8765 0.0.0.0:0 LISTENING 100 [proc: python.exe]\nTCP 0.0.0.0:23 0.0.0.0:0 LISTENING 200 [proc: telnetd]", mode="ports")
        prev_entry = {"id": "prev1", "name": "Baseline Scan", "timestamp": "2026-12-07T00:00:00Z", "report": prev_report}

        curr_report = run_audit("TCP 127.0.0.1:8765 0.0.0.0:0 LISTENING 100 [proc: python.exe]\nTCP 0.0.0.0:9090 0.0.0.0:0 LISTENING 300 [proc: app.exe]", mode="ports")
        diff = compute_audit_diff(curr_report, prev_entry)
        self.assertIsNotNone(diff)
        self.assertEqual([p["port"] for p in diff["newly_opened_ports"]], [9090])
        self.assertEqual([p["port"] for p in diff["closed_ports"]], [23])
        self.assertGreater(diff["score_delta"], 0)

    def test_windows_netstat_pid_enrichment(self) -> None:
        raw = "  TCP    127.0.0.1:8765         0.0.0.0:0              LISTENING       4321\n"
        enriched = _enrich_windows_netstat(raw, {4321: "python.exe"})
        self.assertIn("[proc: python.exe]", enriched)

    def test_config_and_inventory_audit(self) -> None:
        cfg = "hostname R1\nenable password secret\nline vty 0 4\n transport input telnet\n"
        report = run_audit(cfg, mode="config")
        ids = [f["id"] for f in report["findings"]]
        self.assertTrue(any(fid.startswith("cfg-cisco-enable-password") for fid in ids))
        self.assertTrue(any(fid.startswith("cfg-vty-telnet") for fid in ids))
        self.assertIn("cfg-cisco-no-pw-encryption", ids)

        inventory_json = json.dumps(
            [
                {"device": "fw-01", "software": "OpenSSL", "version": "1.1.1k"},
                {"device": "nas-01", "software": "Samba", "version": "4.18", "smbv1": True},
            ]
        )
        inv_report = run_audit(inventory_json, mode="config")
        self.assertEqual(inv_report["summary"]["total"], 2)

    def test_log_audit_aggregates_failures_and_blocks(self) -> None:
        lines = [
            f"Dec 07 10:00:{i:02d} h sshd[10]: Failed password for root from 203.0.113.9 port 440{i} ssh2"
            for i in range(6)
        ] + [
            f"Dec 07 10:01:{i:02d} h kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.7 DST=10.0.0.1 DPT={20 + i}"
            for i in range(5)
        ]
        report = run_audit("\n".join(lines), mode="logs")
        self.assertEqual(report["log_stats"]["failed_auth_total"], 6)
        self.assertEqual(report["log_stats"]["blocked_packets_total"], 5)
        self.assertGreaterEqual(report["summary"]["total"], 3)

    def test_secure_baseline_sample_passes(self) -> None:
        baseline = next(s for s in SAMPLES if s["id"] == "secure-baseline")
        report = run_audit(baseline["content"], mode=baseline["mode"])
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")


class _FakeHandler(app_server.AuditRequestHandler):
    """In-memory HTTP handler harness to test routing and JSON responses without sockets."""

    def __init__(self, method: str, path: str, body_bytes: bytes = b"") -> None:
        self.command = method
        self.path = path
        self.request_version = "HTTP/1.1"
        self.headers = email.message.Message()
        if body_bytes:
            self.headers["Content-Length"] = str(len(body_bytes))
            self.headers["Content-Type"] = "application/json"
        self.rfile = io.BytesIO(body_bytes)
        self.wfile = io.BytesIO()
        self.status_code = 0
        self.resp_headers: list[tuple[str, str]] = []

    def send_response(self, code: int, message: str | None = None) -> None:
        self.status_code = int(code)

    def send_header(self, keyword: str, value: str) -> None:
        self.resp_headers.append((keyword, value))

    def end_headers(self) -> None:
        return


class HttpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.orig_history = app_server.HISTORY_FILE
        self.orig_policy = app_server.POLICY_FILE
        app_server.HISTORY_FILE = Path(self.tmp_dir.name) / "history.json"
        app_server.POLICY_FILE = Path(self.tmp_dir.name) / "policy.json"
        save_policy(load_policy(), app_server.POLICY_FILE)

    def tearDown(self) -> None:
        app_server.HISTORY_FILE = self.orig_history
        app_server.POLICY_FILE = self.orig_policy
        self.tmp_dir.cleanup()

    def _invoke(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        handler = _FakeHandler(method, path, raw_body)
        getattr(handler, f"do_{method}")()
        return handler.status_code, handler.wfile.getvalue()

    def test_health_samples_policy_and_audit_diff_flow(self) -> None:
        status, raw = self._invoke("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["status"], "ok")

        status, raw = self._invoke("GET", "/api/policy")
        self.assertEqual(status, 200)
        self.assertIn("trusted_ports", json.loads(raw)["policy"])

        status, raw = self._invoke("PUT", "/api/policy", {"trusted_ports": [8088], "trusted_processes": ["custom.exe"], "expected_bindings": []})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["policy"]["trusted_ports"], [8088])

        # First audit
        status, raw = self._invoke("POST", "/api/audit", {"name": "Scan 1", "mode": "ports", "content": "TCP 0.0.0.0:8088 0.0.0.0:0 LISTENING 500 [proc: custom.exe]"})
        self.assertEqual(status, 200)
        first = json.loads(raw)
        self.assertIsNone(first["diff"])

        # Second audit with newly opened port -> diff populated
        status, raw = self._invoke("POST", "/api/audit", {"name": "Scan 2", "mode": "ports", "content": "TCP 0.0.0.0:8088 0.0.0.0:0 LISTENING 500 [proc: custom.exe]\nTCP 0.0.0.0:23 0.0.0.0:0 LISTENING 600 [proc: telnetd]"})
        self.assertEqual(status, 200)
        second = json.loads(raw)
        self.assertIsNotNone(second["diff"])
        self.assertEqual([p["port"] for p in second["diff"]["newly_opened_ports"]], [23])

        status, raw = self._invoke("DELETE", "/api/history")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["cleared"])

    def test_live_port_collection_endpoint(self) -> None:
        mocked_collection = {
            "platform": "Windows",
            "command": "netstat -ano + tasklist",
            "collected_at": "2026-12-07T19:00:00Z",
            "raw_output": "  TCP    127.0.0.1:8765    0.0.0.0:0    LISTENING    1234",
            "enriched_output": "  TCP    127.0.0.1:8765    0.0.0.0:0    LISTENING    1234 [proc: python.exe]",
            "resolved_pids": 1,
        }
        with patch("server.collect_local_ports", return_value=mocked_collection):
            status, raw = self._invoke("POST", "/api/collect/ports")
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["collection"]["resolved_pids"], 1)
        self.assertEqual(data["report"]["parsed_ports"][0]["service"], "python.exe")

    def test_empty_audit_payload_returns_400(self) -> None:
        status, raw = self._invoke("POST", "/api/audit", {"content": "   "})
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(raw))

    def test_static_assets_and_traversal_block(self) -> None:
        status, html = self._invoke("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"NetShield Auditor", html)
        self.assertIn(b"manifest.webmanifest", html)

        status, manifest_raw = self._invoke("GET", "/manifest.webmanifest")
        self.assertEqual(status, 200)
        manifest = json.loads(manifest_raw)
        self.assertEqual(manifest["display"], "standalone")
        self.assertGreaterEqual(len(manifest["icons"]), 2)

        status, png = self._invoke("GET", "/icons/icon-192.png")
        self.assertEqual(status, 200)
        self.assertTrue(png.startswith(b"\x89PNG"))

        status, _ = self._invoke("GET", "/../server.py")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
