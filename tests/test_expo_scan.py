#!/usr/bin/env python3
"""Expo-scan 测试：不依赖外网，全部离线。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from expo_scan import targets  # noqa: E402
from expo_scan.cli import parse_ports  # noqa: E402
from expo_scan.findings import Finding, Report, Severity  # noqa: E402


class TargetTests(unittest.TestCase):
    def test_parse_plain_host(self):
        self.assertEqual(targets.parse_target("localhost").display, "localhost")

    def test_parse_host_port(self):
        target = targets.parse_target("10.0.0.2:8080")
        self.assertEqual((target.host, target.port), ("10.0.0.2", 8080))

    def test_parse_url(self):
        target = targets.parse_target("https://example.local:8443/")
        self.assertEqual((target.host, target.port), ("example.local", 8443))

    def test_parse_ipv6(self):
        target = targets.parse_target("[::1]:9000")
        self.assertEqual((target.host, target.port), ("::1", 9000))

    def test_trailing_colon(self):
        target = targets.parse_target("host:")
        self.assertEqual((target.host, target.port), ("host", None))

    def test_invalid_port(self):
        with self.assertRaises(targets.TargetError):
            targets.parse_target("host:99999")

    def test_scope(self):
        self.assertEqual(targets.describe_scope("127.0.0.1"), "loopback")
        self.assertEqual(targets.describe_scope("10.1.2.3"), "private")
        self.assertEqual(targets.describe_scope("8.8.8.8"), "public")

    def test_authorization_required_for_public(self):
        self.assertTrue(targets.requires_authorization("8.8.8.8"))
        self.assertFalse(targets.requires_authorization("192.168.1.1"))


class PortListTests(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_dedup_and_sort(self):
        self.assertEqual(parse_ports("443,80,443"), [80, 443])

    def test_invalid(self):
        with self.assertRaises(targets.TargetError):
            parse_ports("abc")
        with self.assertRaises(targets.TargetError):
            parse_ports("10-5")

    def test_too_many(self):
        with self.assertRaises(targets.TargetError):
            parse_ports("1-600")


class FindingsTests(unittest.TestCase):
    def test_severity_order_and_icon(self):
        self.assertGreater(Severity.CRITICAL, Severity.HIGH)
        self.assertEqual(Severity.CRITICAL.label, "CRITICAL")

    def test_exit_code_threshold(self):
        report = Report()
        report.add(Finding("A", Severity.MEDIUM, "t", "m"))
        self.assertEqual(report.exit_code(), 0)
        self.assertEqual(report.exit_code(Severity.MEDIUM), 1)

    def test_report_counts_and_exit_code(self):
        report = Report(targets=["127.0.0.1"])
        report.add(Finding("A", Severity.MEDIUM, "t", "m"))
        self.assertEqual(report.exit_code(), 0)
        report.add(Finding("B", Severity.HIGH, "t", "h"))
        self.assertEqual(report.exit_code(), 1)
        self.assertEqual(report.counts()["HIGH"], 1)

    def test_json_shape(self):
        report = Report(targets=["127.0.0.1"])
        report.add(Finding("A", Severity.LOW, "t", "m", evidence="e", fix="f"))
        payload = report.to_dict()
        self.assertEqual(payload["tool"], "expo-scan")
        self.assertEqual(payload["findings"][0]["severity"], "LOW")
        self.assertIn("summary", payload)


class HttpAnalysisTests(unittest.TestCase):
    def _response(self, body="", headers=None, status=200):
        from expo_scan.http_checks import HttpResponse

        return HttpResponse(status=status, headers=headers or {}, body=body)

    def test_fingerprint_jupyter(self):
        from expo_scan.http_checks import fingerprint

        response = self._response("<html><title>Jupyter Notebook</title></html>")
        name, severity = fingerprint(response)
        self.assertEqual(name, "Jupyter Notebook")
        self.assertEqual(severity, Severity.HIGH)

    def test_missing_headers_reported(self):
        from expo_scan.http_checks import analyze

        findings = analyze("h:80", self._response(headers={"server": "nginx/1.25"}), tls=False, port=80)
        codes = {f.code for f in findings}
        self.assertIn("EXPO-HTTP-HEADERS", codes)
        self.assertIn("EXPO-HTTP-BANNER", codes)

    def test_healthy_response_has_no_findings(self):
        from expo_scan.http_checks import analyze

        headers = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
        }
        findings = analyze("h:443", self._response(headers=headers), tls=True, port=443)
        self.assertEqual(findings, [])

    def test_http_without_redirect(self):
        from expo_scan.http_checks import analyze

        findings = analyze("h:80", self._response(headers={}), tls=False, port=80)
        self.assertIn("EXPO-HTTP-NO-REDIRECT", {f.code for f in findings})

    def test_http_redirect_is_clean(self):
        from expo_scan.http_checks import analyze

        headers = {"location": "https://h/"}
        findings = analyze("h:80", self._response(status=301, headers=headers), tls=False, port=80)
        self.assertNotIn("EXPO-HTTP-NO-REDIRECT", {f.code for f in findings})

    def test_insecure_cookie(self):
        from expo_scan.http_checks import HttpResponse, analyze

        response = HttpResponse(
            status=200,
            headers={},
            cookies=["session=abc; Path=/"],
            body="",
        )
        findings = analyze("h:443", response, tls=True, port=443)
        self.assertIn("EXPO-HTTP-COOKIE", {f.code for f in findings})

    def test_cors_wildcard_with_credentials_is_high(self):
        from expo_scan.http_checks import analyze

        headers = {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
        findings = analyze("h:443", self._response(headers=headers), tls=True, port=443)
        cors = [f for f in findings if f.code == "EXPO-HTTP-CORS"]
        self.assertEqual(cors[0].severity, Severity.HIGH)

    def test_deep_probe_uses_markers(self):
        from expo_scan import http_checks

        responses = {
            "/.git/config": http_checks.HttpResponse(status=200, headers={}, body="[core]\n"),
            "/.env": http_checks.HttpResponse(status=200, headers={}, body="SECRET=1\n"),
            "/server-status": http_checks.HttpResponse(status=200, headers={}, body="<html>"),
        }
        with mock.patch.object(
            http_checks, "fetch", side_effect=lambda *a, **k: responses.get(k.get("path"), http_checks.HttpResponse(status=404))
        ):
            findings = http_checks.probe_deep("h", 80, tls=False)
        codes = {f.code for f in findings}
        self.assertTrue(any("git" in code.lower() for code in codes))
        self.assertTrue(any("env" in code.lower() for code in codes))
        self.assertFalse(any("server-status" in code for code in codes))

    def test_directory_listing(self):
        from expo_scan.http_checks import analyze

        body = "<html><title>Index of /backup</title></html>"
        findings = analyze("h:80", self._response(body=body), tls=False, port=80)
        self.assertIn("EXPO-HTTP-DIRLIST", {f.code for f in findings})

    def test_hsts_only_for_https(self):
        from expo_scan.http_checks import analyze

        findings = analyze("h:443", self._response(headers={}), tls=True, port=443)
        self.assertIn("EXPO-HTTP-HSTS", {f.code for f in findings})


class TlsClassifyTests(unittest.TestCase):
    def test_expired(self):
        from expo_scan.tls_checks import classify_error

        self.assertEqual(classify_error("certificate has expired"), "证书已过期")

    def test_hostname(self):
        from expo_scan.tls_checks import classify_error

        self.assertEqual(classify_error("hostname mismatch"), "证书与域名不匹配")

    def test_self_signed(self):
        from expo_scan.tls_checks import classify_error

        self.assertEqual(classify_error("self-signed certificate"), "自签名证书")


class LocalListenerTests(unittest.TestCase):
    def test_parses_wildcard_and_loopback(self):
        from expo_scan.local_exposure import listeners

        sample = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
            "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000\n"
            "   1: 0100007F:1F91 00000000:0000 0A 00000000:00000000\n"
            "   2: 00000000:0016 00000000:0000 01 00000000:00000000\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tcp").write_text(sample, encoding="utf-8")
            found = listeners(root)
        by_port = {item.port: item for item in found}
        self.assertTrue(by_port[8080].wildcard)
        self.assertEqual(by_port[8080].address, "0.0.0.0")
        self.assertFalse(by_port[8081].wildcard)
        self.assertNotIn(22, by_port)  # 状态不是 LISTEN

    def test_ipv6_decoding(self):
        from expo_scan.local_exposure import _decode_address

        self.assertEqual(_decode_address("00000000000000000000000001000000", True)[0], "::1")
        self.assertTrue(_decode_address("00000000000000000000000000000000", True)[1])

    def test_banner_grab(self):
        import socket
        import threading

        from expo_scan.ports import grab_banner

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve():
            conn, _ = server.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.0\r\n")
            conn.close()
            server.close()

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            self.assertIn("OpenSSH_9.0", grab_banner("127.0.0.1", port))
        finally:
            thread.join(timeout=2)

    def test_parse_lsof(self):
        from expo_scan.local_exposure import parse_lsof

        sample = (
            "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "python3  1234 user    5u  IPv4 0x1      0t0  TCP *:8080 (LISTEN)\n"
            "python3  1234 user    6u  IPv6 0x2      0t0  TCP [::1]:8888 (LISTEN)\n"
        )
        found = {item.port: item for item in parse_lsof(sample)}
        self.assertTrue(found[8080].wildcard)
        self.assertFalse(found[8888].wildcard)

    def test_parse_netstat(self):
        from expo_scan.local_exposure import parse_netstat

        sample = (
            "  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1234\n"
            "  TCP    [::]:445       [::]:0       LISTENING    4\n"
            "  TCP    127.0.0.1:9000 0.0.0.0:0    LISTENING    99\n"
        )
        found = {item.port: item for item in parse_netstat(sample)}
        self.assertTrue(found[135].wildcard)
        self.assertTrue(found[445].wildcard)
        self.assertFalse(found[9000].wildcard)

    def test_macos_dispatch(self):
        from expo_scan import local_exposure

        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(local_exposure.sys, "platform", "darwin"), \
             mock.patch.object(
                 local_exposure,
                 "_run",
                 return_value="python3 1 u 5u IPv4 0x1 0t0 TCP *:8080 (LISTEN)",
             ):
            found = local_exposure.listeners(Path(tmp))
        self.assertEqual([item.port for item in found], [8080])

    def test_windows_dispatch(self):
        from expo_scan import local_exposure

        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(local_exposure.sys, "platform", "win32"), \
             mock.patch.object(
                 local_exposure,
                 "_run",
                 return_value="  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1234",
             ):
            found = local_exposure.listeners(Path(tmp))
        self.assertEqual([item.port for item in found], [135])

    def test_fingerprint_from_cookie(self):
        from expo_scan.http_checks import HttpResponse, fingerprint

        response = HttpResponse(status=200, headers={}, cookies=["grafana_session=abc"], body="")
        name, _ = fingerprint(response)
        self.assertEqual(name, "Grafana")

    def test_missing_proc_returns_empty(self):
        from expo_scan.local_exposure import listeners

        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(listeners(Path(tmp)), [])


class DockerTests(unittest.TestCase):
    def test_skips_without_docker(self):
        from expo_scan import docker_checks

        with mock.patch.object(docker_checks.shutil, "which", return_value=None):
            findings, notes = docker_checks.scan()
        self.assertEqual(findings, [])
        self.assertTrue(any("docker" in note for note in notes))

    def test_public_port_and_dangerous_mounts(self):
        from expo_scan import docker_checks

        ps = json.dumps({"Names": "redis", "Ports": "0.0.0.0:6379->6379/tcp"})
        inspect = json.dumps(
            [
                {
                    "Name": "/app",
                    "HostConfig": {"NetworkMode": "host", "Privileged": True},
                    "Mounts": [
                        {"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"},
                        {"Source": "/", "Destination": "/host"},
                    ],
                }
            ]
        )
        with mock.patch.object(docker_checks.shutil, "which", return_value="/usr/bin/docker"), \
             mock.patch.object(docker_checks, "_run", side_effect=[ps, "abc123", inspect]):
            findings, _ = docker_checks.scan()
        codes = {f.code for f in findings}
        self.assertIn("EXPO-DOCKER-PUBLIC-PORT", codes)
        self.assertIn("EXPO-DOCKER-HOSTNET", codes)
        self.assertIn("EXPO-DOCKER-PRIVILEGED", codes)
        self.assertIn("EXPO-DOCKER-SOCK", codes)
        self.assertIn("EXPO-DOCKER-ROOT-USER", codes)
        self.assertIn("EXPO-DOCKER-ROOT", codes)


class PortSelectionTests(unittest.TestCase):
    def test_full_selects_1024_ports(self):
        from expo_scan.cli import build_parser, select_ports
        from expo_scan.targets import Target

        args = build_parser().parse_args(["127.0.0.1", "--full"])
        self.assertEqual(len(select_ports(Target("127.0.0.1"), args)), 1024)

    def test_explicit_port_wins(self):
        from expo_scan.cli import build_parser, select_ports
        from expo_scan.targets import Target

        args = build_parser().parse_args(["127.0.0.1", "--full"])
        self.assertEqual(select_ports(Target("127.0.0.1", 8888), args), [8888])


class CliTests(unittest.TestCase):
    def test_public_target_requires_authorization(self):
        from expo_scan.cli import main

        with mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            self.assertEqual(main(["8.8.8.8"]), 2)

    def test_invalid_target(self):
        from expo_scan.cli import main

        with mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            self.assertEqual(main(["host:abc"]), 2)

    def test_loopback_only_port_is_downgraded(self):
        from expo_scan import cli
        from expo_scan.local_exposure import LocalListener
        from expo_scan.targets import Target

        listeners = [
            LocalListener(6379, "0.0.0.0", True),
            LocalListener(8888, "127.0.0.1", False),
        ]
        args = cli.build_parser().parse_args(
            ["127.0.0.1", "--no-docker", "--no-http"]
        )
        with mock.patch.object(cli.ports, "scan_ports", return_value=[6379, 8888]), \
             mock.patch.object(cli.local_exposure, "listeners", return_value=listeners):
            findings, _ = cli.scan_target(Target("127.0.0.1"), args)
        by_port = {f.target: f for f in findings}
        self.assertEqual(by_port["127.0.0.1:6379"].severity, Severity.CRITICAL)
        self.assertEqual(by_port["127.0.0.1:8888"].severity, Severity.LOW)
        self.assertIn("监听所有网卡", by_port["127.0.0.1:6379"].evidence)

    def test_json_run_with_mocked_scan(self):
        from expo_scan import cli

        with mock.patch.object(cli.ports, "scan_ports", return_value=[8080]), \
             mock.patch.object(cli.http_checks, "fetch") as fetch, \
             mock.patch("sys.stdout"):
            fetch.return_value = cli.http_checks.HttpResponse(status=200, headers={}, body="")
            self.assertEqual(cli.main(["127.0.0.1", "--no-docker", "--json"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
