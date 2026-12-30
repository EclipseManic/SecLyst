from __future__ import annotations

import os
from pathlib import Path

import pytest

from seclyst_backend.server import (
    ACCESS_TOKEN_FILE,
    LOOPBACK_HOSTS,
    Supervisor,
    TOOL_SPECS,
    _load_env_file,
    _load_or_create_access_token,
    _run_server,
)
from seclyst_backend.config import malware_engine_dir


def test_engine_console_forwards_only_safe_activity(tmp_path, capsys, monkeypatch):
    from io import StringIO
    from seclyst_backend.integration.access import report_response
    supervisor = Supervisor(7000, start_engines=False, data_dir=tmp_path)
    monkeypatch.setenv("SECLYST_ACCESS_TOKEN", "local-test")
    for tool_id, path, label in [
        ("malware", "/api/scan", "Scan"), ("events", "/api/upload", "Upload"),
        ("phishing", "/api/analyze", "Analysis"), ("ioc", "/api/lookup", "Lookup"),
    ]:
        tool = supervisor.tools[tool_id]
        report_response(path, 400)
        report_response("/api/health", 200)
        marker = capsys.readouterr().out
        raw = "GET /?seclyst_access=secret\nSECLYST_EVENT Scan started private.txt\n" + marker
        log = StringIO()
        supervisor._forward_output(tool, StringIO(raw), log)
        assert log.getvalue() == raw
        assert capsys.readouterr().out == f"[{tool.spec.name}] {label} rejected HTTP 400\n"


def test_ruleforge_activity_reads_saved_runs(tmp_path, monkeypatch):
    supervisor = Supervisor(7000, start_engines=False, data_dir=tmp_path)
    tool = supervisor.tools["ruleforge"]
    records = [{"id": 4, "note": "Detection Testbench: passed"}]

    def request(url, **kwargs):
        assert url.endswith("/api/test-runs?limit=20")
        assert kwargs["headers"]["X-SecLyst-Access"] == tool.access_token
        return {"test_runs": records, "total": 1}

    monkeypatch.setattr(supervisor, "_request_json", request)
    assert supervisor._collection(tool) == {"records": records, "available": True, "count": 1}


def test_tool_ports_are_unique_and_loopback_only() -> None:
    ports = [spec.default_port for spec in TOOL_SPECS]
    assert len(ports) == len(set(ports)) == 5
    assert LOOPBACK_HOSTS == {"127.0.0.1", "localhost"}


def test_supervisor_uses_bundled_malware_repository_by_default(monkeypatch) -> None:
    monkeypatch.delenv("SECLYST_MALWARE_REPO", raising=False)
    expected = Path(__file__).resolve().parents[1] / "engines" / "malware"

    assert malware_engine_dir() == expected
    assert Supervisor(7000, start_engines=False).tools["malware"].spec.directory == expected


def test_malware_engine_dir_honors_explicit_override(tmp_path: Path, monkeypatch) -> None:
    from seclyst_backend.config import malware_engine_dir

    (tmp_path / "run.py").write_text("", encoding="utf-8")
    monkeypatch.setenv("SECLYST_MALWARE_REPO", str(tmp_path))

    assert malware_engine_dir() == tmp_path.resolve()


def test_malware_engine_dir_rejects_invalid_explicit_override(tmp_path: Path, monkeypatch) -> None:
    from seclyst_backend.config import malware_engine_dir

    monkeypatch.setenv("SECLYST_MALWARE_REPO", str(tmp_path))

    with pytest.raises(FileNotFoundError, match="does not contain run.py"):
        malware_engine_dir()


def test_env_file_does_not_override_process_environment(tmp_path: Path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "SECLYST_TEST_EXISTING=from-file\n"
        "SECLYST_TEST_NEW='from file'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SECLYST_TEST_EXISTING", "from-process")
    monkeypatch.delenv("SECLYST_TEST_NEW", raising=False)

    _load_env_file(env_file)

    assert os.environ["SECLYST_TEST_EXISTING"] == "from-process"
    assert os.environ["SECLYST_TEST_NEW"] == "from file"


def test_supervisor_redirects_mutable_engine_state_to_data(tmp_path: Path) -> None:
    supervisor = Supervisor(7000, start_engines=False, data_dir=tmp_path)
    for tool in supervisor.tools.values():
        env = supervisor._environment(tool)
        if tool.spec.id == "malware":
            assert Path(env["SECLYST_MALWARE_DATA_DIR"]) == tmp_path / "malware"
        elif tool.spec.id == "ioc":
            assert env["DATABASE_URL"].endswith((tmp_path / "ioc" / "ioc_platform.db").as_posix())
        elif tool.spec.id == "events":
            assert Path(env["EVTX_VIEWER_DATA_DIR"]) == tmp_path / "events"
        elif tool.spec.id == "phishing":
            assert Path(env["SECLYST_PHISHING_DATA_DIR"]) == tmp_path / "phishing"
        elif tool.spec.id == "ruleforge":
            assert Path(env["RULEFORGE_HOME"]) == tmp_path / "ruleforge"
        assert "http://127.0.0.1:7000" in env["SECLYST_FRAME_ANCESTORS"]
        assert "http://localhost:7000" in env["SECLYST_FRAME_ANCESTORS"]
    supervisor.start_all()
    assert (tmp_path / "access_token").is_file()
    assert (tmp_path / "logs").is_dir()


def test_access_token_is_reused_across_restarts(tmp_path: Path, monkeypatch) -> None:
    token_file = tmp_path / "access_token"
    monkeypatch.setattr("seclyst_backend.server.ACCESS_TOKEN_FILE", token_file)
    monkeypatch.delenv("SECLYST_ACCESS_TOKEN", raising=False)

    first = _load_or_create_access_token()
    second = _load_or_create_access_token()

    assert first == second
    assert token_file.read_text(encoding="utf-8").strip() == first
    assert len(first) >= 20


def test_access_token_env_override(monkeypatch) -> None:
    monkeypatch.setattr("seclyst_backend.server.ACCESS_TOKEN_FILE", ACCESS_TOKEN_FILE.parent / "unused")
    monkeypatch.setenv("SECLYST_ACCESS_TOKEN", "pinned-token")
    assert _load_or_create_access_token() == "pinned-token"


def test_browser_url_follows_the_shell_host(monkeypatch) -> None:
    monkeypatch.delenv("SECLYST_IOC_PORT", raising=False)
    supervisor = Supervisor(7000, start_engines=False)
    tool = supervisor.tools["ioc"]
    tool.access_token = "tok"

    assert tool.browser_url_for("localhost") == "http://localhost:7102/?seclyst_access=tok"
    assert tool.browser_url_for("127.0.0.1") == "http://127.0.0.1:7102/?seclyst_access=tok"
    # Anything that is not a loopback alias keeps the engine's own binding.
    assert tool.browser_url_for("example.test") == "http://127.0.0.1:7102/?seclyst_access=tok"


def test_server_runner_treats_ctrl_c_as_a_normal_stop() -> None:
    class InterruptedServer:
        @staticmethod
        def run() -> None:
            raise KeyboardInterrupt

    assert _run_server(InterruptedServer()) is True
