import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from seclyst_backend.api.settings import TOOL_SCHEMAS, engine_config_file, tool_environment
from seclyst_backend.app import create_app
from seclyst_backend.config import malware_engine_dir
from seclyst_backend.database.session import Database
from seclyst_backend.jobs.service import JobService


class Supervisor:
    tools = {}
    status = staticmethod(lambda: {"tools": {}})
    summary = staticmethod(lambda: {"collections": {}})


def test_tool_settings_are_central_and_persistent(tmp_path):
    db = Database(tmp_path / "db.sqlite", create_schema=True)
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<!doctype html>")
    app = create_app(
        supervisor=Supervisor(),
        job_service=JobService(db),
        durable_jobs_enabled=True,
        web_root=web,
        data_dir=tmp_path / "data",
    )
    api = TestClient(app)
    saved = api.put("/api/v1/settings/tools/events", json={"values": {"page_limit": 500}})
    assert saved.status_code == 200 and saved.json()["restart_required"] is True
    settings = api.get("/api/v1/settings").json()
    assert settings["tools"]["events"]["values"]["page_limit"] == 500
    assert settings["tools"]["events"]["schema"]["page_limit"]["env"] == "EVTX_VIEWER_PAGE_LIMIT"
    assert "virustotal" in settings["providers"]
    assert settings["providers"]["virustotal"]["category"] == "shared"
    assert api.put("/api/v1/settings/tools/events", json={"values": {"page_limit": 999999}}).status_code == 422
    reset = api.delete("/api/v1/settings/tools/events")
    assert reset.status_code == 200 and reset.json()["values"]["page_limit"] == 200
    db.dispose()


# ── The Settings screen may only offer what the engines read ────────────────
# Every field on that screen used to be hand-written, and several of them named
# environment variables no engine had ever read: turning them on changed
# nothing. These tests make that class of mistake impossible to reintroduce.

ENGINES = Path(__file__).resolve().parent.parent / "engines"


def engine_source(tool: str) -> str:
    parts = []
    engine_dir = malware_engine_dir() if tool == "malware" else ENGINES / tool
    for path in engine_dir.rglob("*.py"):
        if {"tests", "test", "__pycache__"} & set(path.parts):
            continue
        parts.append(path.read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(parts)


def test_every_offered_setting_is_read_by_its_engine():
    for tool, schema in TOOL_SCHEMAS.items():
        source = engine_source(tool)
        for name, definition in schema.items():
            needle = name.split(".", 1)[1] if definition.get("transport") == "config" else definition["env"]
            assert needle in source, f"{tool}.{name} is offered but the {tool} engine never reads {needle!r}"


def test_malware_settings_are_the_engines_own_config_keys():
    config = json.loads((malware_engine_dir() / "config.json").read_text(encoding="utf-8"))
    schema = TOOL_SCHEMAS["malware"]
    for section in ("rate_limits", "timeouts", "analysis"):
        for key in config[section]:
            assert f"{section}.{key}" in schema, f"{section}.{key} is missing from the Settings screen"
    # Provider blocks hold credentials, which belong in the API section only.
    assert not {"virustotal", "hybrid_analysis", "triage", "filescan"} & set(schema)


def test_malware_config_is_written_for_the_engine(tmp_path):
    target = tmp_path / "config.json"
    env = engine_config_file("malware", {"analysis.enrichment_depth": "fast", "timeouts.max_retries": 5}, target)
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["analysis"]["enrichment_depth"] == "fast"
    assert written["timeouts"]["max_retries"] == 5
    assert written["analysis"]["enable_virustotal"] is True, "untouched keys must keep the engine's own value"
    assert env == {"SECLYST_MALWARE_CONFIG": str(target)}
    assert engine_config_file("ioc", {"x": 1}, tmp_path / "other.json") == {}


def test_config_settings_do_not_become_environment_variables():
    env = tool_environment("malware", {"analysis.enrichment_depth": "fast"})
    assert env == {}
    env = tool_environment("ruleforge", {"history_home": ""})
    assert env == {}, "an empty value must not blank out the supervisor's default"


def _client(tmp_path):
    db = Database(tmp_path / "db.sqlite", create_schema=True)
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<!doctype html>")
    app = create_app(
        supervisor=Supervisor(),
        job_service=JobService(db),
        durable_jobs_enabled=True,
        web_root=web,
        data_dir=tmp_path / "data",
    )
    return TestClient(app), db


def test_numbers_and_choices_are_validated(tmp_path):
    api, db = _client(tmp_path)
    number = api.put("/api/v1/settings/tools/ioc", json={"values": {"scoring_override_min_weight": 1.4}})
    assert number.status_code == 200 and number.json()["values"]["scoring_override_min_weight"] == 1.4
    assert api.put("/api/v1/settings/tools/ioc", json={"values": {"scoring_override_min_weight": 900}}).status_code == 422
    assert api.put("/api/v1/settings/tools/malware", json={"values": {"analysis.enrichment_depth": "fast"}}).status_code == 200
    assert api.put("/api/v1/settings/tools/malware", json={"values": {"analysis.enrichment_depth": "sideways"}}).status_code == 422
    assert api.put("/api/v1/settings/tools/ioc", json={"values": {"no_such_setting": 1}}).status_code == 422
    db.dispose()


def test_saved_values_that_left_the_schema_are_dropped(tmp_path):
    api, db = _client(tmp_path)
    path = tmp_path / "data" / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"tools": {"ioc": {"cache_ttl_seconds": 900, "max_batch_iocs": 50}}}), encoding="utf-8")
    values = api.get("/api/v1/settings").json()["tools"]["ioc"]["values"]
    assert "cache_ttl_seconds" not in values, "a setting the engine never read must not survive"
    assert values["max_batch_iocs"] == 50
    assert api.put("/api/v1/settings/tools/ioc", json={"values": values}).status_code == 200
    db.dispose()


def test_a_saved_setting_reaches_the_engine_it_configures(tmp_path, monkeypatch):
    """The whole chain, the way a restart walks it.

    The earlier tests each cover one link. This one follows the value from the
    screen to the file the engine opens: saved over HTTP, merged into the
    engine's config at boot, written into the runtime directory, and handed to
    the engine as SECLYST_MALWARE_CONFIG.
    """
    api, db = _client(tmp_path)
    saved = api.put("/api/v1/settings/tools/malware", json={"values": {"timeouts.max_file_size": 5242880}})
    assert saved.status_code == 200

    from seclyst_backend import server

    supervisor = server.Supervisor(7000, data_dir=tmp_path / "data")
    env = supervisor._environment(supervisor.tools["malware"])

    config = Path(env["SECLYST_MALWARE_CONFIG"])
    written = json.loads(config.read_text(encoding="utf-8"))
    assert written["timeouts"]["max_file_size"] == 5242880, "the saved value must reach the engine"
    shipped = json.loads((malware_engine_dir() / "config.json").read_text(encoding="utf-8"))
    assert written["analysis"]["enrichment_depth"] == shipped["analysis"]["enrichment_depth"], (
        "an option nobody touched keeps the engine's value"
    )

    assert shipped["timeouts"]["max_file_size"] == 152428800, "the engine's tracked config must not be edited"
    db.dispose()


def test_the_malware_engine_reads_the_platforms_copy(tmp_path, monkeypatch):
    """The engine's own web limit comes from the file Seclyst hands it."""
    pytest.importorskip("flask", reason="the engine needs its own runtime installed")
    engine_dir = malware_engine_dir()
    shipped = json.loads((engine_dir / "config.json").read_text(encoding="utf-8"))
    shipped["timeouts"]["max_file_size"] = 5242880
    config = tmp_path / "config.json"
    config.write_text(json.dumps(shipped), encoding="utf-8")

    monkeypatch.setenv("SECLYST_MALWARE_CONFIG", str(config))
    monkeypatch.setenv("SECLYST_MALWARE_DATA_DIR", str(tmp_path / "engine-data"))
    monkeypatch.syspath_prepend(str(engine_dir))
    spec = importlib.util.spec_from_file_location("malware_engine_run", engine_dir / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.MAX_UPLOAD_BYTES == 5242880
