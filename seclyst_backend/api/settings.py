from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..providers.credentials import CredentialStore, PROVIDER_ENV_KEYS

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])

PROVIDER_TOOLS = {
    "virustotal": ["malware", "ioc", "phishing"],
    "urlscan": ["ioc", "phishing"],
    "hybrid_analysis": ["malware", "ioc"],
    "filescan": ["malware", "ioc"],
    "abuseipdb": ["ioc"],
    "shodan": ["ioc"],
    "otx": ["ioc"],
    "greynoise": ["ioc"],
    "censys": ["ioc"],
    "ipinfo": ["ioc"],
    "nvd": ["ioc"],
    "etherscan": ["ioc"],
    "abstractapi": ["phishing"],
    "ipqualityscore": ["phishing"],
    "hunter": ["phishing"],
    "malwarebazaar": ["ioc"],
    "threatfox": ["ioc"],
    "urlhaus": ["ioc"],
    "triage": ["malware", "ioc"],
    "chainabuse": ["ioc"],
    "hudson_rock": ["ioc"],
}


def field(
    label: str, kind: str, default: Any, description: str, env: str, group: str = "General", **limits: Any
) -> dict[str, Any]:
    return {
        "label": label,
        "type": kind,
        "default": default,
        "description": description,
        "env": env,
        "group": group,
        **limits,
    }


# ── Malware ───────────────────────────────────────────────────────────────
# Malware keeps every runtime option in `engines/malware/config.json` and reads
# that file at import. This schema is generated from the file itself, so the
# Settings screen can only offer an option the engine actually reads, and a key
# added to the file shows up here without a second list to keep in step.
# MALWARE_META only supplies the words; the type comes from the shipped value.
#
# The four provider blocks in that file hold API keys and are deliberately not
# part of this schema: credentials belong in the API section, not here.

ROOT = Path(__file__).resolve().parents[2]
MALWARE_CONFIG = ROOT / "engines" / "malware" / "config.json"

MALWARE_SECTIONS = {
    "rate_limits": "Provider pacing",
    "timeouts": "Timeouts and limits",
    "analysis": "Providers",
}

MALWARE_META: dict[str, dict[str, Any]] = {
    "rate_limits.virustotal": {
        "label": "VirusTotal interval",
        "description": "Seconds between VirusTotal requests. The free tier allows about four a minute.",
        "min": 0,
        "max": 3600,
    },
    "rate_limits.hybrid_analysis": {
        "label": "Hybrid Analysis interval",
        "description": "Seconds between Hybrid Analysis requests.",
        "min": 0,
        "max": 3600,
    },
    "rate_limits.triage": {
        "label": "Triage interval",
        "description": "Seconds between Tria.ge requests.",
        "min": 0,
        "max": 3600,
    },
    "rate_limits.filescan": {
        "label": "FileScan interval",
        "description": "Seconds between FileScan.io requests.",
        "min": 0,
        "max": 3600,
    },
    "timeouts.request_timeout": {
        "label": "Request timeout",
        "description": "Seconds before an outbound provider request is abandoned.",
        "min": 1,
        "max": 600,
    },
    "timeouts.max_retries": {
        "label": "Retries per request",
        "description": "How many times a failed provider request is retried before it is reported.",
        "min": 0,
        "max": 10,
    },
    "timeouts.backoff_factor": {
        "label": "Retry backoff factor",
        "description": "Multiplier applied to the wait between retries.",
        "min": 0,
        "max": 60,
    },
    "timeouts.max_file_size": {
        "label": "Maximum sample size",
        "description": "Largest sample the engine accepts, in bytes. This is also the web upload limit.",
        "min": 1024,
        "max": 4294967296,
    },
    "timeouts.max_concurrent_scans": {
        "label": "Concurrent scans",
        "description": "How many scans may run at once. Extra uploads are refused as busy.",
        "min": 1,
        "max": 16,
    },
    "timeouts.enable_ssl_verification": {
        "label": "Verify provider certificates",
        "description": "Leave on. Turning it off accepts any certificate a provider presents.",
    },
    "timeouts.vt_poll_max_seconds": {
        "label": "VirusTotal analysis wait",
        "description": "Longest wait for a submitted file's VirusTotal analysis to finish.",
        "min": 1,
        "max": 3600,
    },
    "timeouts.ha_poll_max_seconds": {
        "label": "Hybrid Analysis analysis wait",
        "description": "Longest wait for a Hybrid Analysis report to finish.",
        "min": 1,
        "max": 3600,
    },
    "timeouts.submission_timeout_seconds": {
        "label": "Submission timeout",
        "description": "Overall ceiling for one upload to a sandbox service.",
        "min": 1,
        "max": 3600,
    },
    "analysis.enable_virustotal": {
        "label": "Query VirusTotal",
        "description": "Use VirusTotal when online analysis runs.",
    },
    "analysis.enable_hybrid_analysis": {
        "label": "Query Hybrid Analysis",
        "description": "Use Hybrid Analysis when online analysis runs.",
    },
    "analysis.enable_triage": {
        "label": "Query Triage",
        "description": "Use Tria.ge when online analysis runs.",
    },
    "analysis.enable_filescan": {
        "label": "Query FileScan.io",
        "description": "Use FileScan.io when online analysis runs.",
    },
    "analysis.submit_unknown_to_vt": {
        "label": "Upload unknown files to VirusTotal",
        "description": "Sends a sample VirusTotal does not already hold. Off keeps private files private.",
        "group": "Upload permission",
    },
    "analysis.submit_unknown_to_ha": {
        "label": "Upload unknown files to Hybrid Analysis",
        "description": "Sends an unknown sample to Hybrid Analysis.",
        "group": "Upload permission",
    },
    "analysis.submit_unknown_to_triage": {
        "label": "Upload unknown files to Triage",
        "description": "Sends an unknown sample to Tria.ge.",
        "group": "Upload permission",
    },
    "analysis.submit_unknown_to_filescan": {
        "label": "Upload unknown files to FileScan.io",
        "description": "Sends an unknown sample to FileScan.io.",
        "group": "Upload permission",
    },
    "analysis.filescan_private_submissions": {
        "label": "FileScan private submissions",
        "description": "Ask FileScan.io to keep the submission private.",
        "group": "Upload permission",
    },
    "analysis.filescan_allow_public_fallback": {
        "label": "FileScan public fallback",
        "description": "Fall back to a public submission when a private one is not possible.",
        "group": "Upload permission",
    },
    "analysis.triage_poll_seconds": {
        "label": "Triage report wait",
        "description": "Longest wait for a Triage report.",
        "min": 1,
        "max": 3600,
        "group": "Sandbox and polling",
    },
    "analysis.triage_poll_interval_seconds": {
        "label": "Triage poll interval",
        "description": "Seconds between Triage report checks.",
        "min": 1,
        "max": 300,
        "group": "Sandbox and polling",
    },
    "analysis.filescan_poll_max_seconds": {
        "label": "FileScan report wait",
        "description": "Longest wait for a FileScan.io report.",
        "min": 1,
        "max": 3600,
        "group": "Sandbox and polling",
    },
    "analysis.filescan_poll_interval_seconds": {
        "label": "FileScan poll interval",
        "description": "Seconds between FileScan.io report checks.",
        "min": 1,
        "max": 300,
        "group": "Sandbox and polling",
    },
    "analysis.triage_fetch_task_reports": {
        "label": "Fetch Triage task reports",
        "description": "Download per-task reports in addition to the summary.",
        "group": "Sandbox and polling",
    },
    "analysis.triage_fetch_static_report": {
        "label": "Fetch Triage static report",
        "description": "Download the static analysis report from Triage.",
        "group": "Sandbox and polling",
    },
    "analysis.triage_max_task_reports": {
        "label": "Triage task report limit",
        "description": "How many task reports one lookup may fetch.",
        "min": 0,
        "max": 20,
        "group": "Sandbox and polling",
    },
    "analysis.ha_submission_mode": {
        "label": "Hybrid Analysis submission mode",
        "description": "sandbox runs the full analysis; quick uses the quicker quick-scan endpoint.",
        "options": ["sandbox", "quick"],
        "group": "Sandbox and polling",
    },
    "analysis.ha_environment_id": {
        "label": "Hybrid Analysis environment",
        "description": "Sandbox environment id used for full submissions.",
        "min": 1,
        "max": 1000,
        "group": "Sandbox and polling",
    },
    "analysis.enrichment_depth": {
        "label": "Enrichment depth",
        "description": "deep fetches task and static reports; fast keeps to the summary.",
        "options": ["fast", "deep"],
        "group": "Depth and cache",
    },
    "analysis.api_cache_file": {
        "label": "Provider cache file",
        "description": "Cache database path, relative to the engine directory.",
        "group": "Depth and cache",
    },
    "analysis.api_cache_ttl_seconds": {
        "label": "Provider cache lifetime",
        "description": "How long a provider answer is reused before it is asked again.",
        "min": 0,
        "max": 604800,
        "group": "Depth and cache",
    },
    "analysis.enable_macho_analysis": {
        "label": "Mach-O analysis",
        "description": "Parse macOS and iOS binaries.",
        "group": "Analyzers",
    },
    "analysis.enable_apk_analysis": {
        "label": "APK analysis",
        "description": "Parse Android packages.",
        "group": "Analyzers",
    },
    "analysis.enable_deep_pdf": {
        "label": "Deep PDF analysis",
        "description": "Walk PDF objects, scripts and embedded files.",
        "group": "Analyzers",
    },
    "analysis.enable_deep_office": {
        "label": "Deep Office analysis",
        "description": "Walk OLE and OOXML documents, macros and embedded objects.",
        "group": "Analyzers",
    },
    "analysis.enable_mitre_sandbox_merge": {
        "label": "Merge sandbox MITRE results",
        "description": "Fold sandbox-reported ATT&CK techniques into the report.",
        "group": "Analyzers",
    },
}


def _malware_schema() -> dict[str, dict[str, Any]]:
    try:
        config = json.loads(MALWARE_CONFIG.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    schema: dict[str, dict[str, Any]] = {}
    for section, fallback_group in MALWARE_SECTIONS.items():
        values = config.get(section)
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            name = f"{section}.{key}"
            meta = MALWARE_META.get(name, {})
            if isinstance(value, bool):
                kind = "boolean"
            elif isinstance(value, float):
                kind = "number"
            elif isinstance(value, int):
                kind = "integer"
            else:
                kind = "string"
            limits = {limit: meta[limit] for limit in ("min", "max", "options") if limit in meta}
            schema[name] = {
                **field(
                    meta.get("label", key.replace("_", " ").capitalize()),
                    kind,
                    value,
                    meta.get("description", "Value read from the engine's own config.json."),
                    f"config.json · {name}",
                    meta.get("group", fallback_group),
                    **limits,
                ),
                "transport": "config",
            }
    # Read by the engine but absent from the shipped file, so it is the one
    # option that cannot be generated from it.
    schema["timeouts.yara_match_timeout"] = {
        **field(
            "YARA match timeout",
            "integer",
            20,
            "Seconds allowed for one YARA match before that file is given up on.",
            "config.json · timeouts.yara_match_timeout",
            "Timeouts and limits",
            min=1,
            max=600,
        ),
        "transport": "config",
    }
    return schema


TOOL_SCHEMAS: dict[str, dict[str, dict[str, Any]]] = {
    "malware": _malware_schema(),
    "ioc": {
        "active_port_scan": field(
            "Active port scanning",
            "boolean",
            False,
            "Permit active network probes against an indicator's host.",
            "ENABLE_ACTIVE_PORT_SCAN",
            "Safety switches",
        ),
        "url_content_fetch": field(
            "URL content fetching",
            "boolean",
            False,
            "Permit fetching the content behind a URL.",
            "ENABLE_URL_CONTENT_FETCH",
            "Safety switches",
        ),
        "public_url_submission": field(
            "Public URL submission",
            "boolean",
            False,
            "Permit submitting a URL to a public service.",
            "ENABLE_PUBLIC_URL_SUBMISSION",
            "Safety switches",
        ),
        "webhooks_enabled": field(
            "Outbound webhooks",
            "boolean",
            False,
            "Send lookup results to configured webhook endpoints.",
            "WEBHOOKS_ENABLED",
            "Safety switches",
        ),
        "max_concurrent_lookups": field(
            "Concurrent lookups",
            "integer",
            4,
            "Indicators enriched at the same time.",
            "MAX_CONCURRENT_LOOKUPS",
            "Throughput",
            min=1,
            max=64,
        ),
        "max_pending_lookups": field(
            "Queued lookups",
            "integer",
            32,
            "Indicators allowed to wait for a free slot.",
            "MAX_PENDING_LOOKUPS",
            "Throughput",
            min=1,
            max=512,
        ),
        "max_batch_iocs": field(
            "Batch indicator limit",
            "integer",
            100,
            "Maximum indicators in one batch job.",
            "MAX_BATCH_IOCS",
            "Throughput",
            min=1,
            max=1000,
        ),
        "lookup_rate_limit_per_minute": field(
            "Lookups per minute",
            "integer",
            30,
            "Per-client lookup rate.",
            "LOOKUP_RATE_LIMIT_PER_MINUTE",
            "Throughput",
            min=1,
            max=6000,
        ),
        "lookup_global_rate_limit_per_minute": field(
            "Global lookups per minute",
            "integer",
            300,
            "Ceiling across every client.",
            "LOOKUP_GLOBAL_RATE_LIMIT_PER_MINUTE",
            "Throughput",
            min=1,
            max=60000,
        ),
        "ioc_deadline_seconds": field(
            "Per-indicator deadline",
            "number",
            60.0,
            "Seconds one indicator may take before its partial result is returned.",
            "IOC_DEADLINE_SECONDS",
            "Deadlines",
            min=1,
            max=3600,
        ),
        "batch_deadline_seconds": field(
            "Batch deadline",
            "integer",
            300,
            "Seconds a whole batch may run.",
            "BATCH_DEADLINE_SECONDS",
            "Deadlines",
            min=1,
            max=86400,
        ),
        "provider_timeout_seconds": field(
            "Provider timeout",
            "number",
            20.0,
            "Seconds one provider call may take.",
            "PROVIDER_TIMEOUT_SECONDS",
            "Deadlines",
            min=1,
            max=600,
        ),
        "network_timeout_seconds": field(
            "Network timeout",
            "number",
            15.0,
            "Seconds any outbound connection may take.",
            "NETWORK_TIMEOUT_SECONDS",
            "Deadlines",
            min=1,
            max=600,
        ),
        "queue_wait_timeout_seconds": field(
            "Queue wait timeout",
            "number",
            10.0,
            "How long a lookup waits for a free slot before it is refused.",
            "QUEUE_WAIT_TIMEOUT_SECONDS",
            "Deadlines",
            min=0,
            max=600,
        ),
        "scoring_override_min_weight": field(
            "Override weight floor",
            "number",
            1.2,
            "Cumulative malicious weight two sources need before they override a clean verdict.",
            "SCORING_OVERRIDE_MIN_WEIGHT",
            "Scoring",
            min=0,
            max=100,
        ),
        "scoring_override_count_high": field(
            "High-confidence source count",
            "integer",
            2,
            "Malicious sources that force a high verdict.",
            "SCORING_OVERRIDE_COUNT_HIGH",
            "Scoring",
            min=1,
            max=20,
        ),
        "scoring_override_count_medium": field(
            "Medium-confidence source count",
            "integer",
            1,
            "Malicious sources that force a medium verdict.",
            "SCORING_OVERRIDE_COUNT_MEDIUM",
            "Scoring",
            min=1,
            max=20,
        ),
        "history_retention_days": field(
            "History retention",
            "integer",
            30,
            "Days of lookup history kept before the cleanup job purges it.",
            "HISTORY_RETENTION_DAYS",
            "Data",
            min=1,
            max=3650,
        ),
        "enabled_sources": field(
            "Enabled sources",
            "string",
            "",
            "Comma-separated provider allowlist for privacy. Empty uses every available source.",
            "ENABLED_SOURCES",
            "Data",
        ),
    },
    "events": {
        "max_upload_mb": field(
            "Maximum EVTX file",
            "integer",
            100,
            "Maximum size per EVTX file in MB.",
            "EVTX_VIEWER_MAX_UPLOAD_MB",
            "Upload limits",
            min=1,
            max=4096,
        ),
        "max_files_per_upload": field(
            "Files per upload",
            "integer",
            500,
            "Maximum EVTX files in one upload.",
            "EVTX_VIEWER_MAX_FILES",
            "Upload limits",
            min=1,
            max=5000,
        ),
        "max_request_mb": field(
            "Maximum request",
            "integer",
            2048,
            "Combined request ceiling in MB.",
            "EVTX_VIEWER_MAX_REQUEST_MB",
            "Upload limits",
            min=1,
            max=16384,
        ),
        "max_events_per_file": field(
            "Events per file",
            "integer",
            0,
            "Per-file event ceiling; zero means unlimited.",
            "EVTX_VIEWER_MAX_EVENTS_PER_FILE",
            "Upload limits",
            min=0,
            max=50000000,
        ),
        "page_limit": field(
            "Events per page",
            "integer",
            200,
            "Rows loaded by the Events interface.",
            "EVTX_VIEWER_PAGE_LIMIT",
            "Interface",
            min=25,
            max=2000,
        ),
        "store_raw": field(
            "Store raw event XML",
            "boolean",
            False,
            "Retain raw XML for detailed forensics. Costs index space.",
            "EVTX_VIEWER_STORE_RAW",
            "Ingestion",
        ),
        "concurrent_ingest": field(
            "Concurrent ingestion",
            "integer",
            2,
            "Simultaneous ingestion jobs.",
            "EVTX_VIEWER_CONCURRENT_INGEST",
            "Ingestion",
            min=1,
            max=16,
        ),
        "delete_after_ingest": field(
            "Delete uploaded copies",
            "boolean",
            True,
            "Remove temporary EVTX copies after ingestion.",
            "EVTX_VIEWER_DELETE_AFTER_INGEST",
            "Ingestion",
        ),
    },
    "phishing": {
        "vt_delay_seconds": field(
            "VirusTotal delay",
            "integer",
            16,
            "Seconds between VirusTotal requests. The free tier allows four a minute.",
            "VT_DELAY_SECONDS",
            "VirusTotal",
            min=0,
            max=300,
        ),
        "max_vt_items": field(
            "VirusTotal item limit",
            "integer",
            10,
            "Maximum observables enriched per email.",
            "MAX_VT_ITEMS",
            "VirusTotal",
            min=0,
            max=100,
        ),
        "vt_timeout_seconds": field(
            "VirusTotal timeout",
            "integer",
            15,
            "Seconds one VirusTotal request may take.",
            "VT_TIMEOUT_SECONDS",
            "VirusTotal",
            min=1,
            max=300,
        ),
        "urlscan_submit_timeout_seconds": field(
            "urlscan submission timeout",
            "integer",
            15,
            "Seconds a urlscan.io submission may take.",
            "URLSCAN_SUBMIT_TIMEOUT_SECONDS",
            "urlscan.io",
            min=1,
            max=300,
        ),
        "urlscan_poll_timeout_seconds": field(
            "urlscan poll timeout",
            "integer",
            8,
            "Seconds spent waiting for a urlscan.io result.",
            "URLSCAN_POLL_TIMEOUT_SECONDS",
            "urlscan.io",
            min=1,
            max=300,
        ),
        "max_urlscan_items": field(
            "urlscan item limit",
            "integer",
            5,
            "Maximum URLs submitted to urlscan.io per email.",
            "MAX_URLSCAN_ITEMS",
            "urlscan.io",
            min=0,
            max=100,
        ),
    },
    "ruleforge": {
        "history_home": field(
            "History directory",
            "string",
            "",
            "Where RuleForge keeps its rule history. Empty uses Seclyst's runtime data directory.",
            "RULEFORGE_HOME",
            "Storage",
        ),
    },
}



class ProviderUpdate(BaseModel):
    secret: str | None = Field(default=None, max_length=4096)
    env_name: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]*$")


class ToolSettings(BaseModel):
    values: dict[str, bool | int | float | str] = Field(default_factory=dict)


def config_path(request: Request) -> Path:
    return request.app.state.data_dir / "settings.json"


def empty() -> dict:
    return {"tools": {tool: {} for tool in TOOL_SCHEMAS}, "api_env_aliases": {}}


def load(request: Request) -> dict:
    path = config_path(request)
    if not path.is_file():
        return empty()
    try:
        return {**empty(), **json.loads(path.read_text(encoding="utf-8"))}
    except (OSError, json.JSONDecodeError):
        return empty()


def save(request: Request, data: dict) -> None:
    path = config_path(request)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def defaults(tool: str) -> dict:
    return {name: definition["default"] for name, definition in TOOL_SCHEMAS[tool].items()}


def stored_values(tool: str, data: dict) -> dict:
    """Saved values that still exist in the schema.

    A setting removed from a schema must not survive in `settings.json` and
    come back as an unknown key the next time the panel is saved.
    """
    schema = TOOL_SCHEMAS[tool]
    return {name: value for name, value in data.get("tools", {}).get(tool, {}).items() if name in schema}


def validate(tool: str, values: dict) -> dict:
    schema = TOOL_SCHEMAS[tool]
    clean = defaults(tool)
    for name, value in values.items():
        if name not in schema:
            raise HTTPException(422, detail={"code": "unknown_setting", "message": f"Unknown {tool} setting: {name}"})
        definition = schema[name]
        kind = definition["type"]
        if kind == "boolean" and not isinstance(value, bool):
            raise HTTPException(422, detail={"code": "invalid_setting", "message": f"{name} must be boolean."})
        if kind == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
            raise HTTPException(422, detail={"code": "invalid_setting", "message": f"{name} must be integer."})
        if kind == "number":
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise HTTPException(422, detail={"code": "invalid_setting", "message": f"{name} must be a number."})
            value = float(value)
        if kind in {"integer", "number"} and not definition.get("min", value) <= value <= definition.get("max", value):
            raise HTTPException(
                422, detail={"code": "invalid_setting", "message": f"{name} is outside its allowed range."}
            )
        if kind == "string" and not isinstance(value, str):
            raise HTTPException(422, detail={"code": "invalid_setting", "message": f"{name} must be text."})
        options = definition.get("options")
        if options and value not in options:
            raise HTTPException(
                422,
                detail={"code": "invalid_setting", "message": f"{name} must be one of: {', '.join(options)}."},
            )
        clean[name] = value
    return clean


@router.get("")
def settings(request: Request):
    data = load(request)
    credentials = CredentialStore()
    providers = {}
    for provider, env_names in sorted(PROVIDER_ENV_KEYS.items()):
        selected = data.get("api_env_aliases", {}).get(provider) or env_names[0]
        source = credentials.source(provider, extra_env_names=(selected,))
        providers[provider] = {
            "configured": bool(source),
            "source": source or "none",
            "env_name": selected,
            "known_env_names": list(env_names),
            "tools": PROVIDER_TOOLS.get(provider, []),
            "category": "shared" if len(PROVIDER_TOOLS.get(provider, [])) > 1 else "per_tool",
        }
    return {
        "providers": providers,
        "tools": {
            tool: {"values": {**defaults(tool), **stored_values(tool, data)}, "schema": schema}
            for tool, schema in TOOL_SCHEMAS.items()
        },
    }


@router.put("/tools/{tool}")
def update_tool(tool: str, body: ToolSettings, request: Request):
    if tool not in TOOL_SCHEMAS:
        raise HTTPException(404, detail={"code": "unknown_tool", "message": "Unknown tool."})
    data = load(request)
    values = validate(tool, body.values)
    data["tools"][tool] = values
    save(request, data)
    return {"tool": tool, "values": values, "restart_required": True}


@router.delete("/tools/{tool}")
def reset_tool(tool: str, request: Request):
    if tool not in TOOL_SCHEMAS:
        raise HTTPException(404, detail={"code": "unknown_tool", "message": "Unknown tool."})
    data = load(request)
    data["tools"][tool] = {}
    save(request, data)
    return {"tool": tool, "values": defaults(tool), "restart_required": True}


@router.put("/providers/{provider}")
def update_provider(provider: str, body: ProviderUpdate, request: Request):
    if provider not in PROVIDER_ENV_KEYS:
        raise HTTPException(404, detail={"code": "unknown_provider", "message": "Unknown provider."})
    data = load(request)
    if body.env_name:
        data.setdefault("api_env_aliases", {})[provider] = body.env_name
    if body.secret:
        CredentialStore().set(provider, body.secret)
    save(request, data)
    return {
        "provider": provider,
        "configured": CredentialStore().configured(provider, extra_env_names=(body.env_name,) if body.env_name else ()),
    }


@router.delete("/providers/{provider}")
def delete_provider(provider: str, request: Request):
    if provider not in PROVIDER_ENV_KEYS:
        raise HTTPException(404, detail={"code": "unknown_provider", "message": "Unknown provider."})
    CredentialStore().remove(provider)
    data = load(request)
    data.get("api_env_aliases", {}).pop(provider, None)
    save(request, data)
    return {"provider": provider, "configured": False}


def tool_environment(tool: str, values: dict) -> dict[str, str]:
    """Environment overrides for one engine.

    Only settings the engine reads from the environment become variables. A
    config-file setting is skipped, and an empty string means "not set" so it
    can never blank out a value the engine or the supervisor already chose.
    """
    result = {}
    for name, definition in TOOL_SCHEMAS[tool].items():
        if definition.get("transport") == "config":
            continue
        value = values.get(name, definition["default"])
        if isinstance(value, str) and not value.strip():
            continue
        result[definition["env"]] = "true" if value is True else "false" if value is False else str(value)
    return result


def engine_config_file(tool: str, values: dict, target: Path) -> dict[str, str]:
    """Write the engine's own config file for a tool, returning the env that points at it.

    Malware reads `config.json` at import, so a platform setting has to reach it
    as a file. Seclyst writes the merged copy into its own runtime directory
    instead of editing the engine's tracked file, and tells the engine where it
    is. Every key the user did not touch keeps the value the engine shipped.
    """
    if tool != "malware" or not values:
        return {}
    try:
        config = json.loads(MALWARE_CONFIG.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        config = {}
    for name, value in values.items():
        if "." not in name:
            continue
        section, key = name.split(".", 1)
        if not isinstance(config.get(section), dict):
            config[section] = {}
        config[section][key] = value
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"SECLYST_MALWARE_CONFIG": str(target)}
