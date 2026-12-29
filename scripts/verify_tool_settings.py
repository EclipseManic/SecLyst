"""End-to-end check: a setting saved on the Tool configuration screen must reach
the engine as a real config file, without editing the engine's tracked config.

Run it against a live server whose password gate is off for the check:

    set SECLYST_AUTH=false && python run.py --no-browser --port 7301
    python scripts/verify_tool_settings.py 7301

The config file is written when Seclyst starts an engine, so start the run without
--no-engines if you want to inspect data/malware/config.json afterwards.
"""

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 7301
ROOT = f"http://127.0.0.1:{PORT}/api/v1"


def call(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        ROOT + path, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read())


def main() -> int:
    settings = call("GET", "/settings")
    tools = settings.get("tools", {})
    failures = []

    for name in ("malware", "ioc", "phishing", "ruleforge", "events"):
        schema = tools.get(name, {}).get("schema", {})
        groups = sorted({field.get("group", "General") for field in schema.values()})
        print(f"{name:10s} {len(schema):3d} settings in {len(groups)} group(s)")
        if name in ("malware", "ioc") and not schema:
            failures.append(f"{name} exposes no settings at all")

    if len(tools.get("malware", {}).get("schema", {})) != 41:
        failures.append("malware schema is not the 41 options from config.json")

    ioc_env = {definition.get("env") for definition in tools.get("ioc", {}).get("schema", {}).values()}
    for expected in ("MAX_CONCURRENT_LOOKUPS", "MAX_BATCH_IOCS", "IOC_DEADLINE_SECONDS"):
        if expected not in ioc_env:
            failures.append(f"ioc is missing its real variable {expected}")

    key, value = "timeouts.max_file_size", 5242880
    saved = call("PUT", "/settings/tools/malware", {"values": {key: value}})
    stored = saved.get("values", {}).get(key)
    print(f"saved {key}={stored} (restart_required={saved.get('restart_required')})")
    if stored != value:
        failures.append(f"the save did not stick: {key} came back as {stored!r}")

    reloaded = call("GET", "/settings")["tools"]["malware"]["values"].get(key)
    print(f"reloaded {key}={reloaded}")
    if reloaded != value:
        failures.append(f"the value did not survive a reload: {reloaded!r}")

    tracked = BASE / "engines" / "malware" / "config.json"
    tracked_value = json.loads(tracked.read_text(encoding="utf-8"))["timeouts"]["max_file_size"]
    print(f"engines/malware/config.json still says {tracked_value}")
    if tracked_value == value:
        failures.append("the engine's tracked config.json was edited instead of a copy")

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
