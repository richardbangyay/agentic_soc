"""Runtime settings, read from the environment (and an optional .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader. Within the file the last value wins (so a line appended at the end overrides
    the default above it); variables already set in the shell win over the file."""
    if not path.is_file():
        return
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    for key, value in values.items():
        os.environ.setdefault(key, value)


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _analysts(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in raw.split(","):
        if ":" in pair:
            name, _, pw = pair.partition(":")
            if name.strip() and pw:
                out[name.strip()] = pw
    return out


@dataclass
class Settings:
    model: str = "claude-opus-5-5"
    wazuh_api_url: str = "https://localhost:55000"
    wazuh_api_user: str = "wazuh-wui"
    wazuh_api_password: str = ""
    indexer_url: str = "https://localhost:9200"
    indexer_user: str = "admin"
    indexer_password: str = ""
    verify_tls: bool | str = False
    db_path: str = "aegis.db"
    analysts: dict[str, str] = field(default_factory=dict)
    min_alert_level: int = 5
    autoclose_confidence: float = 0.85
    spotcheck_rate: float = 0.1
    never_autoclose_level: int = 12
    poll_seconds: int = 60
    correlation_minutes: int = 60
    webhook_url: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    demo: bool = False
    use_fallbacks: bool = True
    detections_dir: str = "detections"
    daily_budget_usd: float = 0.0  # 0 = no cap
    price_input_per_mtok: float = 4.0
    price_output_per_mtok: float = 20.0
    product_name: str = "AegisIQ"  # what the console calls itself (white-label brands change it)
    build_version: str = ""  # which code this copy was built from, set by the Docker image
    banner: str = ""  # "{product}" becomes the product name
    idle_minutes: int = 5  # browser sessions end after this many minutes without activity; 0 = off
    scheduled_agents: bool = True
    lab_control_dir: str = ""  # set on the hosted lab: console buttons drop requests here for the host runner
    lab_admins: set[str] = field(default_factory=set)
    lab_attack_cooldown_minutes: int = 10
    lab_computers: set[str] = field(default_factory=lambda: {"web-01"})  # test computers that a reset repairs itself
    viewers: set[str] = field(default_factory=set)  # view-only logins: can read everything, change nothing
    viewers_run_scenarios: bool = False  # let view-only logins press Run attack / Run iPad scenario
    executive_view: bool = True  # case pages open in plain-English view; ?view=analyst shows the original
    showcase: bool = False
    showcase_dir: str = "showcase-data"
    showcase_reset_hours: int = 24
    showcase_agent_runs_per_day: int = 0
    jamf_webhook_secret: str = ""  # set to accept Jamf Pro webhooks at /integrations/jamf/webhook
    jamf_url: str = ""  # e.g. https://yourcompany.jamfcloud.com; with the client id/secret, enables posture checks
    jamf_client_id: str = ""
    jamf_client_secret: str = ""
    jamf_device_allowlist: set[str] = field(default_factory=set)  # serials/UDIDs; empty = every iPad
    efb_app_id: str = "com.foreflight.ForeFlightMobile"  # EFB app that must stay installed on fleet iPads
    efb_min_ipados: str = "18.0"  # iPadOS baseline for EFB iPads

    @classmethod
    def from_env(cls, dotenv: str | Path = ".env") -> Settings:
        _load_dotenv(Path(dotenv))
        env = os.environ.get
        verify_raw = env("WAZUH_VERIFY_TLS", "false")
        verify: bool | str
        if verify_raw.lower() in {"false", "0", "no"}:
            verify = False
        elif verify_raw.lower() in {"true", "1", "yes"}:
            verify = True
        else:
            verify = verify_raw  # path to a CA bundle
        product = env("AEGIS_PRODUCT_NAME", "").strip() or "AegisIQ"
        return cls(
            model=env("AEGIS_MODEL", "claude-opus-5-5"),
            wazuh_api_url=env("WAZUH_API_URL", "https://localhost:55000").rstrip("/"),
            wazuh_api_user=env("WAZUH_API_USER", "wazuh-wui"),
            wazuh_api_password=env("WAZUH_API_PASSWORD", ""),
            indexer_url=env("WAZUH_INDEXER_URL", "https://localhost:9200").rstrip("/"),
            indexer_user=env("WAZUH_INDEXER_USER", "admin"),
            indexer_password=env("WAZUH_INDEXER_PASSWORD", ""),
            verify_tls=verify,
            db_path=env("AEGIS_DB", "aegis.db"),
            analysts=_analysts(env("AEGIS_ANALYSTS", "")),
            min_alert_level=int(env("AEGIS_MIN_ALERT_LEVEL", "5")),
            autoclose_confidence=float(env("AEGIS_AUTOCLOSE_CONFIDENCE", "0.85")),
            spotcheck_rate=float(env("AEGIS_SPOTCHECK_RATE", "0.1")),
            never_autoclose_level=int(env("AEGIS_NEVER_AUTOCLOSE_LEVEL", "12")),
            poll_seconds=int(env("AEGIS_POLL_SECONDS", "60")),
            correlation_minutes=int(env("AEGIS_CORRELATION_MINUTES", "60")),
            webhook_url=env("AEGIS_WEBHOOK_URL", ""),
            virustotal_api_key=env("VIRUSTOTAL_API_KEY", ""),
            abuseipdb_api_key=env("ABUSEIPDB_API_KEY", ""),
            demo=_bool(env("AEGIS_DEMO"), False),
            use_fallbacks=_bool(env("AEGIS_FALLBACKS"), True),
            detections_dir=env("AEGIS_DETECTIONS_DIR", "detections"),
            daily_budget_usd=float(env("AEGIS_DAILY_BUDGET_USD", "0") or 0),
            price_input_per_mtok=float(env("AEGIS_PRICE_INPUT_PER_MTOK", "4") or 4),
            price_output_per_mtok=float(env("AEGIS_PRICE_OUTPUT_PER_MTOK", "20") or 20),
            product_name=product,
            build_version=env("AEGIS_BUILD_VERSION", ""),
            banner=env("AEGIS_BANNER", "").replace("{product}", product),
            idle_minutes=int(env("AEGIS_IDLE_MINUTES", "5") or 0),
            scheduled_agents=_bool(env("AEGIS_SCHEDULED_AGENTS"), True),
            lab_control_dir=env("AEGIS_LAB_CONTROL_DIR", ""),
            lab_admins={n.strip() for n in env("AEGIS_LAB_ADMINS", "").split(",") if n.strip()},
            lab_attack_cooldown_minutes=int(env("AEGIS_LAB_ATTACK_COOLDOWN_MINUTES", "10")),
            lab_computers={n.strip() for n in env("AEGIS_LAB_COMPUTERS", "web-01").split(",") if n.strip()},
            viewers={n.strip() for n in env("AEGIS_VIEWERS", "").split(",") if n.strip()},
            viewers_run_scenarios=_bool(env("AEGIS_VIEWERS_RUN_SCENARIOS"), False),
            executive_view=env("AEGIS_EXECUTIVE_VIEW", "1") not in ("0", "false", "no"),
            showcase=_bool(env("AEGIS_SHOWCASE"), False),
            showcase_dir=env("AEGIS_SHOWCASE_DIR", "showcase-data"),
            showcase_reset_hours=int(env("AEGIS_SHOWCASE_RESET_HOURS", "24")),
            showcase_agent_runs_per_day=int(env("AEGIS_SHOWCASE_AGENT_RUNS_PER_DAY", "0")),
            jamf_webhook_secret=env("AEGIS_JAMF_WEBHOOK_SECRET", ""),
            jamf_url=env("AEGIS_JAMF_URL", "").rstrip("/"),
            jamf_client_id=env("AEGIS_JAMF_CLIENT_ID", ""),
            jamf_client_secret=env("AEGIS_JAMF_CLIENT_SECRET", ""),
            jamf_device_allowlist={d.strip() for d in env("AEGIS_JAMF_DEVICES", "").split(",") if d.strip()},
            efb_app_id=env("AEGIS_EFB_APP_ID", "com.foreflight.ForeFlightMobile"),
            efb_min_ipados=env("AEGIS_EFB_MIN_IPADOS", "18.0"),
        )
