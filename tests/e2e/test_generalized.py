"""
Generalized integration tests verifying core operational and integrity capabilities of IronWarden.
Tests gateway configuration hot-reloading on rule changes, JSON structure preservation during
PII redaction, and clean process shutdown behavior on SIGINT signals.
"""
import pytest
import time
import os
import json
import shutil

def test_operational_hot_reload(warden_bin):
    """
    Verify that the gateway detects configuration changes and updates its rules at runtime.
    """
    from conftest import IronWardenRunner
    
    # 1. Setup a dedicated temporary config directory
    tmp_config_dir = "test_hotload_config"
    if os.path.exists(tmp_config_dir):
        shutil.rmtree(tmp_config_dir)
    os.makedirs(tmp_config_dir)
    
    # Create an initial rule file
    initial_rule = {
        "rules": [
            {"id": "initial_secret", "pattern": "SECRET_A", "type": "Dictionary"}
        ]
    }
    rule_file_path = os.path.join(tmp_config_dir, "rules.yaml")
    with open(rule_file_path, "w") as f:
        import yaml
        yaml.dump(initial_rule, f)
        
    runner = IronWardenRunner(warden_bin, env_overrides={"WARDEN_CONFIG_PATH": tmp_config_dir})
    try:
        runner.start()
        
        # 2. Verify initial rule works
        params = {"username": "t", "prompt": "My secret is SECRET_A"}
        resp1 = runner.send_mcp("mcp_sanitize_prompt", params)
        assert len(resp1["result"]["redactions"]) > 0 and "SECRET_A" not in resp1["result"]["sanitized_text"]
        
        # 3. Verify a NEW secret is NOT caught yet
        params_new = {"username": "t", "prompt": "My secret is NEW_SECRET_B"}
        resp2 = runner.send_mcp("mcp_sanitize_prompt", params_new)
        assert "NEW_SECRET_B" in resp2["result"]["sanitized_text"]
        
        # 4. Update the config file with the new secret
        updated_rule = {
            "rules": [
                {"id": "initial_secret", "pattern": "SECRET_A", "type": "Dictionary"},
                {"id": "new_secret", "pattern": "NEW_SECRET_B", "type": "Dictionary"}
            ]
        }
        with open(rule_file_path, "w") as f:
            yaml.dump(updated_rule, f)
            
        print("DEBUG: Rule file updated. Waiting for hot-reload polling (5s interval)...")
        # Polling is 5s, so we wait 10s to be sure.
        time.sleep(10)
        
        # 5. Verify the NEW secret is now caught
        resp3 = runner.send_mcp("mcp_sanitize_prompt", params_new)
        assert "NEW_SECRET_B" not in resp3["result"]["sanitized_text"]
        assert len(resp3["result"]["redactions"]) > 0
        
    finally:
        runner.stop()
        if os.path.exists(tmp_config_dir):
            shutil.rmtree(tmp_config_dir)

def test_integrity_json_preservation(warden):
    """
    Verify that scrubbing PII inside a JSON string doesn't corrupt the JSON structure.
    """
    json_payload = {
        "user": "Alice",
        "email": "alice@example.com",
        "metadata": {"project": "Project Alpha"}
    }
    raw_input = json.dumps(json_payload)
    
    params = {"username": "t", "prompt": raw_input}
    response = warden.send_mcp("mcp_sanitize_prompt", params)
    sanitized_json_str = response["result"]["sanitized_text"]
    
    # 1. Check if it's still valid JSON
    try:
        parsed = json.loads(sanitized_json_str)
    except json.JSONDecodeError:
        pytest.fail("Scrubbing corrupted the JSON structure")
        
    # 2. Check if keys are preserved but values are tokenized
    assert "user" in parsed
    assert any(parsed["user"].startswith(p) for p in ["[NAME_", "[TOKEN_"])
    assert any(parsed["email"].startswith(p) for p in ["[EMAIL_", "[TOKEN_"])
    assert any(parsed["metadata"]["project"].startswith(p) for p in ["[ASSET_", "[PROJECT_", "[TOKEN_"])

def test_operational_graceful_shutdown(warden_bin):
    """
    Verify that the app shuts down cleanly when receiving SIGINT.
    """
    from conftest import IronWardenRunner
    runner = IronWardenRunner(warden_bin)
    runner.start()
    
    # Send a request to ensure it's alive
    runner.send_mcp("initialize", {})
    
    # Trigger stop (which sends SIGINT)
    runner.stop()
    
    # Check logs for graceful shutdown message
    # In main.rs: "IronWarden shutting down..."
    assert any("IronWarden shutting down" in line for line in runner.stderr_output)
    assert any("Bridge: Graceful shutdown signal received" in line for line in runner.stderr_output)


def test_operational_open_stdin_sigint_and_sigterm_clean_exit(warden_bin, jwt_keys, tmp_path):
    """
    Verify open-stdin SIGINT and SIGTERM both return exit code 0 within 5s after
    handling live PII traffic (including Hybrid ONNX inference when model is present).
    """
    import signal
    import socket
    import subprocess
    import threading
    import requests
    import yaml

    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    model_exists = os.path.exists(
        os.path.join(project_root, "data", "models", "distilbert-ner", "model_quantized.onnx")
    )
    rules_dir = os.path.join(project_root, "config", "rules")
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        yaml.safe_dump({"rules_dir": rules_dir, "active_rules": ["rules.yaml"]}),
        encoding="utf-8",
    )

    keys = jwt_keys

    for sig in (signal.SIGINT, signal.SIGTERM):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        sig_dir = tmp_path / f"sig_{sig.value}"
        kb_dir = sig_dir / "kb"
        sig_dir.mkdir(parents=True, exist_ok=True)
        kb_dir.mkdir(parents=True, exist_ok=True)
        audit_db = str(sig_dir / "audit.db")

        env = os.environ.copy()
        env.pop("REDIS_URL", None)
        env.pop("DATABASE_URL", None)
        env.update(
            {
                "WARDEN_ENV": "test",
                "WARDEN_MODE": "hybrid",
                "WARDEN_NER_MODE": "require_hybrid" if model_exists else "heuristic",
                "WARDEN_PEPPER": "this-is-a-valid-32-byte-test-pepper-string!",
                "WARDEN_MCP_SECRET": "test_secret_32_bytes_minimum_length!",
                "JWT_PUBLIC_KEY": keys["public"],
                "WARDEN_JWT_AUDIENCE": "test_audience",
                "WARDEN_JWT_ISSUER": "test_issuer",
                "AUDIT_DB_PATH": audit_db,
                "LANCEDB_PATH": str(kb_dir),
                "KNOWLEDGE_PATH": str(kb_dir),
                "WARDEN_MANIFEST_PATH": str(manifest_path),
                "BRIDGE_PORT": str(port),
                "BRIDGE_ADDR": "127.0.0.1",
                "LOG_FORMAT": "text",
                "LD_LIBRARY_PATH": f"/home/somnerd/lib:/usr/local/lib:/usr/lib:{env.get('LD_LIBRARY_PATH', '')}",
            }
        )

        proc = subprocess.Popen(
            [warden_bin],
            cwd=str(project_root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        stderr_lines = []
        stop_err = threading.Event()

        def drain(p=proc, buf=stderr_lines, ev=stop_err):
            while not ev.is_set():
                ln = p.stderr.readline()
                if not ln:
                    break
                buf.append(ln.rstrip())

        err_thread = threading.Thread(target=drain, daemon=True)
        err_thread.start()
        try:
            deadline = time.time() + 15.0
            healthy = False
            while time.time() < deadline:
                try:
                    r = requests.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
                    if r.status_code == 200:
                        healthy = True
                        break
                except Exception:
                    pass
                time.sleep(0.2)
            assert healthy, f"Bridge /health failed to come up; stderr={stderr_lines}"

            # Send a live PII MCP request and keep stdin open across signal delivery
            req = {
                "jsonrpc": "2.0",
                "method": "mcp_sanitize_prompt",
                "params": {
                    "username": "sig_tester",
                    "prompt": "My email is nikolas.test@example.com and phone +30 6912345678",
                },
                "id": 1,
            }
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()

            mcp_resp = None
            mcp_deadline = time.time() + 15.0
            while time.time() < mcp_deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if line.startswith('{"jsonrpc"'):
                    mcp_resp = json.loads(line)
                    break
            assert mcp_resp is not None and "result" in mcp_resp, f"MCP response missing: {mcp_resp}"
            assert "nikolas.test@example.com" not in mcp_resp["result"]["sanitized_text"]

            # Deliver signal while stdin remains OPEN (must NOT fall back to kill())
            proc.send_signal(sig)
            rc = proc.wait(timeout=5)
            stop_err.set()
            err_thread.join(timeout=2)
            assert rc == 0, f"Expected rc=0 for {sig.name} with open stdin, got rc={rc}; stderr={stderr_lines}"
            assert any("IronWarden shutting down" in line for line in stderr_lines), stderr_lines
        finally:
            stop_err.set()
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def test_zero_config_demo_mode_boot_and_ephemeral_token(warden_bin, tmp_path):
    """
    Verify zero-config development demo mode (no JWT_PUBLIC_KEY, isolated cwd without .env)
    generates an ephemeral Bearer JWT, serves /health & authenticated requests, and exits rc=0.
    """
    import re
    import signal
    import socket
    import subprocess
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import requests
    import yaml

    class ModelsHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            body = json.dumps({"object": "list", "data": [{"id": "gpt-4o"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), ModelsHandler)
    mock_port = mock_srv.server_port
    mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_thread.start()

    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    rules_dir = os.path.join(project_root, "config", "rules")
    demo_cwd = tmp_path / "demo_cwd"
    kb_dir = tmp_path / "demo_kb"
    demo_cwd.mkdir()
    kb_dir.mkdir()
    demo_manifest = tmp_path / "demo_manifest.yaml"
    demo_manifest.write_text(
        yaml.safe_dump({"rules_dir": rules_dir, "active_rules": ["rules.yaml"]}),
        encoding="utf-8",
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    env = os.environ.copy()
    for key in (
        "JWT_PUBLIC_KEY",
        "JWT_PRIVATE_KEY",
        "REDIS_URL",
        "DATABASE_URL",
        "REMOTE_AUDIT_ENDPOINT",
        "WARDEN_JWT_AUDIENCE",
        "WARDEN_JWT_ISSUER",
    ):
        env.pop(key, None)

    env.update(
        {
            "WARDEN_ENV": "development",
            "WARDEN_MODE": "bridge",
            "WARDEN_NER_MODE": "heuristic",
            "WARDEN_PEPPER": "this-is-a-valid-32-byte-test-pepper-string!",
            "WARDEN_MCP_SECRET": "test_secret_32_bytes_minimum_length!",
            "OPENAI_BASE_URL": f"http://127.0.0.1:{mock_port}/v1/chat/completions",
            "OPENAI_API_KEY": "sk-demo",
            "AUDIT_DB_PATH": str(tmp_path / "demo_audit.db"),
            "LANCEDB_PATH": str(kb_dir),
            "KNOWLEDGE_PATH": str(kb_dir),
            "WARDEN_MANIFEST_PATH": str(demo_manifest),
            "BRIDGE_PORT": str(port),
            "BRIDGE_ADDR": "127.0.0.1",
            "ALLOW_FALLBACK": "true",
            "LOG_FORMAT": "text",
            "LD_LIBRARY_PATH": f"/home/somnerd/lib:/usr/local/lib:/usr/lib:{env.get('LD_LIBRARY_PATH', '')}",
        }
    )

    proc = subprocess.Popen(
        [warden_bin],
        cwd=str(demo_cwd),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
    )
    stderr_lines = []
    stop_err = threading.Event()

    def drain():
        while not stop_err.is_set():
            ln = proc.stderr.readline()
            if not ln:
                break
            stderr_lines.append(ln.rstrip())

    err_thread = threading.Thread(target=drain, daemon=True)
    err_thread.start()
    try:
        demo_token = None
        deadline = time.time() + 15.0
        while time.time() < deadline:
            for ln in list(stderr_lines):
                m = re.search(r"Bearer\s+([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)", ln)
                if m:
                    demo_token = m.group(1)
            if demo_token:
                try:
                    r = requests.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
                    if r.status_code == 200:
                        break
                except Exception:
                    pass
            time.sleep(0.2)

        assert demo_token is not None, f"Ephemeral demo Bearer token not logged; stderr={stderr_lines}"
        r_health = requests.get(
            f"http://127.0.0.1:{port}/health",
            headers={"Accept": "application/json"},
            timeout=5,
        )
        assert r_health.status_code == 200
        health_json = r_health.json()
        assert health_json["status"] == "HEALTHY"
        assert "1.3." in health_json["version"]

        r_models = requests.get(
            f"http://127.0.0.1:{port}/v1/models",
            headers={"Authorization": f"Bearer {demo_token}"},
            timeout=5,
        )
        assert r_models.status_code == 200, r_models.text
        assert "gpt-4o" in r_models.text

        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        stop_err.set()
        err_thread.join(timeout=2)
        assert rc == 0, f"Demo mode SIGTERM expected rc=0, got rc={rc}"
    finally:
        stop_err.set()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        mock_srv.shutdown()
