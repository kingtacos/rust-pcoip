"""Two focused CLI allocation checks against synthetic HTTPS, with no credentials.

The invalid session tag deliberately stops before desktop TLS. This checks retry
orchestration and reporting, not PCoIP server interoperability.
"""
import argparse
import os
import http.server
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--binary", type=Path, default=root / "rust/target/release/pcoip-rs")
parser.add_argument("--report", type=Path, default=root / "work/local-macos/mvp-allocation-check.json")
parser.add_argument("--gui-only", action="store_true", help="Check the native application's private Rust pipe bridge instead of the CLI cases")
args = parser.parse_args()
state = {"requests": [], "errors": []}

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            assert self.path == "/pcoip-broker/xml"
            xml = ET.fromstring(self.rfile.read(int(self.headers["Content-Length"])))
            command = list(xml)[0]
            if command.tag != "bye":
                state["requests"].append(command.tag)
            if command.tag == "bye":
                # Session cleanup (native sends bye when closing the broker session).
                body = "<bye-resp/>"
            elif command.tag == "hello":
                body = "<hello-resp><next-authentication><authentication-methods><method>AUTHENTICATION_NOT_REQUIRED</method></authentication-methods></next-authentication></hello-resp>"
            else:
                assert self.headers.get("Cookie") == "session=fixture"
                if command.tag == "get-resource-list":
                    body = "<get-resource-list-resp><result><result-id>LIST_SUCCESSFUL</result-id></result><resource><resource-id>desktop-1</resource-id><resource-name>Fixture</resource-name><resource-type>DESKTOP</resource-type><protocols><protocol>PCOIP</protocol></protocols></resource></get-resource-list-resp>"
                elif command.tag == "allocate-resource":
                    assert command.findtext("resource-id") == "desktop-1"
                    assert command.findtext("client-info/ip-address") == "127.0.0.1"
                    assert command.findtext("client-info/mac-address") == "00:00:00:00:00:00"
                    assert command.findtext("client-info/time-zone-windows")
                    count = state["requests"].count(command.tag)
                    result = "ALLOC_PENDING_TRY_AGAIN" if count == 1 else "ALLOC_SUCCESSFUL"
                    body = f"<allocate-resource-resp><result><result-id>{result}</result-id></result>"
                    if count > 1:
                        body += "<target><ip-address>127.0.0.1</ip-address><hostname>fixture.test</hostname><sni>fixture.test</sni><port>4172</port><session-id>synthetic-private-session</session-id><connect-tag>synthetic-invalid-secret-tag</connect-tag></target>"
                    body += "</allocate-resource-resp>"
                else:
                    raise AssertionError("unexpected broker command " + command.tag)
            payload = f'<pcoip-client version="2.2">{body}</pcoip-client>'.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            if command.tag == "hello":
                self.send_header("Set-Cookie", "session=fixture; Secure; HttpOnly; Path=/")
            self.end_headers()
            self.wfile.write(payload)
        except Exception as error:
            state["errors"].append(str(error))
            self.send_error(500)

with tempfile.TemporaryDirectory(prefix="pcoip-mvp-allocation-") as directory:
    work = Path(directory)
    cert = work / "cert.pem"
    key = work / "key.pem"
    config = work / "openssl.cnf"
    config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n[dn]\nCN=127.0.0.1\n[extensions]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config", str(config), "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    checks = []
    try:
        if args.gui_only:
            login = {"server": f"https://127.0.0.1:{server.server_port}", "username": "fixture-user",
                     "domain": "", "password": "private-pipe-test-password", "ca": str(cert),
                     "hostname": "Fixture Mac", "device_id": "fixture-device"}
            commands = json.dumps(login) + "\n" + json.dumps({"resource_id": "desktop-1"}) + "\n"
            result = subprocess.run([str(args.binary), "gui-session"], input=commands,
                                    capture_output=True, text=True, timeout=15,
                                    env=dict(os.environ, PCOIP_LOG_DIR=str(Path(directory) / "logs")))
            messages = [json.loads(line) for line in result.stdout.splitlines()]
            desktops = next(message for message in messages if message["event"] == "desktops")
            assert desktops["items"] == [{"id": "desktop-1", "name": "Fixture", "state": None}]
            error = next(message for message in messages if message["event"] == "error")
            assert error["stage"] == "desktop-authentication"
            assert state["requests"] == ["hello", "get-resource-list", "allocate-resource", "allocate-resource"]
            assert not state["errors"], state["errors"]
            for secret in ["synthetic-private-session", "synthetic-invalid-secret-tag", "private-pipe-test-password"]:
                assert secret not in result.stdout + result.stderr
            checks.append("native GUI pipe bridge discovers desktops, retains broker cookies through selection/retry, reports authentication failure, and excludes supplied secrets")
        for mode in ([] if args.gui_only else ["resources", "connect"]):
            state.update(requests=[], errors=[])
            report_path = work / "session.json"
            command = [str(args.binary), mode, "--server", f"https://127.0.0.1:{server.server_port}", "--ca", str(cert), "--report", str(report_path)]
            command += ["--resource" if mode == "connect" else "--allocate-resource", "desktop-1"]
            result = subprocess.run(command, capture_output=True, text=True, timeout=15)
            report = json.loads(report_path.read_text())
            assert not state["errors"], state["errors"]
            for secret in ["synthetic-private-session", "synthetic-invalid-secret-tag"]:
                assert secret not in result.stdout + result.stderr + report_path.read_text()
            assert state["requests"][:3] == ["hello", "get-resource-list", "allocate-resource"]
            if mode == "resources":
                assert result.returncode == 0 and report["allocation"] == "pending-retry", result.stderr
                assert len(state["requests"]) == 3
                checks.append("resources diagnostic leaves pending allocation explicit")
            else:
                assert result.returncode != 0 and report["stage"] == "desktop-authentication", result.stderr
                assert report["command"] == "connect" and report["allocation_attempts"] == 2
                assert state["requests"][3:] == ["allocate-resource"]
                checks.append("connect retries pending allocation with cookie reuse, reaches desktop authentication, and reports invalid synthetic tag failure")
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({"checks": checks, "status": "passed", "scope": "Synthetic HTTPS broker; no desktop server or production credentials"}, indent=2) + "\n")
        print(f"{len(checks)} focused checks passed (synthetic HTTPS only).")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
