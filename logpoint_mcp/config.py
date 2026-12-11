"""Runtime configuration.

Every setting comes from an environment variable (or a `.env` file in the working
directory). Each integration has its own prefix, and integrations that aren't
configured are disabled: their tools are simply not registered.
"""
from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

from pydantic import AnyHttpUrl, BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_COMMON = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}

# A comma-separated env var (`A,B,C`) parsed into a list.
CsvList = Annotated[list[str], NoDecode]


def _split_csv(value: object) -> object:
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return value


class LogpointSettings(BaseSettings):
    """Connection to the Logpoint SIEM (Search, Incident and Alert Rule APIs)."""

    model_config = SettingsConfigDict(env_prefix="LOGPOINT_", **_COMMON)

    url: AnyHttpUrl = Field(description="Base URL of the Logpoint server, e.g. https://logpoint.example.com")
    username: str
    secret_key: SecretStr
    verify_ssl: bool = True
    ca_bundle: Path | None = Field(default=None, description="CA bundle for a private/self-signed Logpoint certificate")
    timeout_seconds: float = 30.0
    max_retries: int = 3
    api_version: str = "0.1"

    # Alert Rule (Director) API. It authenticates with a self-signed JWT instead of the secret key.
    jwt_secret: SecretStr | None = None
    jwt_subject: str | None = None
    jwt_scope: str = "alertrules:read"
    jwt_algorithm: str = "HS256"
    # Defaults for rules the MCP server creates.
    alert_rule_repos: CsvList = Field(
        default_factory=lambda: ["default", "_logpoint"],
        description="Repo names (or addresses) new alert rules search when the request names none",
    )
    alert_rule_assignee: str | None = Field(
        default=None, description="Owner of incidents from rules the server creates. Defaults to the JWT subject."
    )

    # Search behaviour and result size (results go into an LLM context window).
    search_timeout_seconds: float = 90.0
    max_rows: int = 500
    max_field_chars: int = 2000

    @field_validator("alert_rule_repos", mode="before")
    @classmethod
    def split_csv(cls, value: object) -> object:
        return _split_csv(value)

    @property
    def base_url(self) -> str:
        return str(self.url).rstrip("/")

    @property
    def verify(self) -> bool | str:
        return str(self.ca_bundle) if self.ca_bundle else self.verify_ssl

    @property
    def alert_rules_enabled(self) -> bool:
        return self.jwt_secret is not None and bool(self.jwt_subject)


class NDRSettings(BaseSettings):
    """Connection to Logpoint NDR (optional). NDR tools are registered only when url, username and password are set.

    NDR has no API keys: it uses a form login (`/auth/loginp`) and a session cookie, so the account must not have MFA.
    """

    model_config = SettingsConfigDict(env_prefix="NDR_", **_COMMON)

    url: AnyHttpUrl | None = Field(default=None, description="Base URL of the NDR server, e.g. https://ndr.example.com")
    username: str | None = None
    password: SecretStr | None = None
    verify_ssl: bool = True
    ca_bundle: Path | None = Field(default=None, description="CA bundle for a private/self-signed NDR certificate")
    timeout_seconds: float = 30.0
    max_retries: int = 3

    # Write guardrails (NDR write tools also need MCP_ALLOW_WRITE_ACTIONS=true).
    max_rule_changes_per_hour: int = Field(default=10, ge=1, description="Tuning rules saved or deleted per hour")
    max_pcap_per_hour: int = Field(default=20, ge=1, description="Raw-data (PCAP) extractions scheduled per hour")
    confirm_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    rule_note_prefix: str = Field(
        default="[MCP]", min_length=1, description="Marks tuning rules this server owns; only those can change"
    )

    @field_validator("url", mode="before")
    @classmethod
    def _blank_url(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value

    @field_validator("url")
    @classmethod
    def _https_only(cls, value: AnyHttpUrl | None) -> AnyHttpUrl | None:
        # The login form posts the password in the request body, so it must never go over plain HTTP.
        if value is not None and value.scheme != "https":
            raise ValueError("must start with https:// (the NDR login sends the password in the request body)")
        return value

    @property
    def enabled(self) -> bool:
        return self.url is not None and bool(self.username) and self.password is not None

    @property
    def base_url(self) -> str:
        return str(self.url).rstrip("/")

    @property
    def verify(self) -> bool | str:
        return str(self.ca_bundle) if self.ca_bundle else self.verify_ssl


class ServerSettings(BaseSettings):
    """The MCP server itself."""

    model_config = SettingsConfigDict(env_prefix="MCP_", **_COMMON)

    allow_write_actions: bool = Field(
        default=False,
        description="Register tools that change Logpoint incidents or reach outside (Jira, email, Teams).",
    )
    # Alert rule changes are a separate opt-in: being allowed to close incidents must not imply being
    # allowed to change what Logpoint detects.
    allow_alert_rule_writes: bool = Field(
        default=False, description="Register tools that create, update, activate and deactivate alert rules."
    )
    allow_alert_rule_delete: bool = Field(
        default=False, description="Also register delete_alert_rules. Needs MCP_ALLOW_ALERT_RULE_WRITES=true too."
    )
    alert_rule_scope: Literal["managed", "all"] = Field(
        default="managed",
        description="managed: only rules this server created can be changed. all: any rule not protected.",
    )
    alert_rule_protected: CsvList = Field(
        default_factory=list,
        description="Rule ids or case-insensitive name globs (e.g. *ransomware*) that can never be changed or deleted",
    )
    alert_rule_name_prefix: str = Field(
        default="AI - ",
        pattern=r"^[A-Za-z0-9 _-]*$",
        description="Prepended to the names of rules the server creates. Logpoint only allows letters, digits, "
                    "spaces, _ and - in rule names.",
    )
    alert_rule_email_allowed_recipients: CsvList = Field(
        default_factory=list,
        description="Addresses or @domains alert rule email notifications may go to, besides the recipients of the "
                    "rule a notification is copied from",
    )
    alert_rule_max_changes_per_hour: int = Field(default=10, ge=1)
    alert_rule_max_daily_triggers: int = Field(
        default=50, ge=1, description="Activation is refused when a test search suggests more triggers per day."
    )
    alert_rule_confirm_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    alert_rule_backup_dir: Path = Field(
        default=Path.home() / ".cache" / "logpoint-mcp" / "alert-rule-backups",
        description="Where a rule's full definition is saved before it is deleted",
    )
    host: str = "127.0.0.1"
    port: int = 8000
    path: str = "/mcp"
    auth_tokens: CsvList = Field(default_factory=list, description="Bearer tokens accepted on the HTTP transport")
    allow_unauthenticated: bool = False
    allowed_hosts: CsvList = Field(
        default_factory=list,
        description="Host headers accepted on the HTTP transport (DNS-rebinding protection), e.g. mcp.example.com:*",
    )
    comment_prefix: str = "[AI triage]"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["text", "json"] = "text"

    @field_validator("auth_tokens", "allowed_hosts", "alert_rule_protected", "alert_rule_email_allowed_recipients",
                     mode="before")
    @classmethod
    def split_csv(cls, value: object) -> object:
        return _split_csv(value)


class VirusTotalSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIRUSTOTAL_", **_COMMON)

    api_key: SecretStr | None = None
    base_url: str = "https://www.virustotal.com/api/v3"

    @property
    def enabled(self) -> bool:
        return self.api_key is not None


class AbuseIPDBSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ABUSEIPDB_", **_COMMON)

    api_key: SecretStr | None = None
    base_url: str = "https://api.abuseipdb.com/api/v2"
    max_age_days: int = 90

    @property
    def enabled(self) -> bool:
        return self.api_key is not None


class MISPSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MISP_", **_COMMON)

    url: AnyHttpUrl | None = None
    api_key: SecretStr | None = None
    verify_ssl: bool = True
    max_results: int = 25

    @property
    def enabled(self) -> bool:
        return self.url is not None and self.api_key is not None


class JiraSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="JIRA_", **_COMMON)

    url: AnyHttpUrl | None = None
    email: str | None = Field(default=None, description="Jira Cloud account email; leave unset for a Data Center PAT")
    api_token: SecretStr | None = None
    project_key: str | None = None
    issue_type: str = "Task"
    labels: CsvList = Field(default_factory=lambda: ["logpoint", "soc-triage"])

    @field_validator("labels", mode="before")
    @classmethod
    def split_csv(cls, value: object) -> object:
        return _split_csv(value)

    @property
    def enabled(self) -> bool:
        return self.url is not None and self.api_token is not None and bool(self.project_key)


class SMTPSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SMTP_", **_COMMON)

    host: str | None = None
    port: int = 587
    username: str | None = None
    password: SecretStr | None = None
    starttls: bool = True
    use_ssl: bool = False
    timeout_seconds: float = 30.0
    from_address: str | None = None
    default_recipients: CsvList = Field(default_factory=list)
    allowed_recipients: CsvList = Field(
        default_factory=list,
        description="Addresses or @domains the server may email. Required: the LLM never picks arbitrary recipients.",
    )

    @field_validator("default_recipients", "allowed_recipients", mode="before")
    @classmethod
    def split_csv(cls, value: object) -> object:
        return _split_csv(value)

    @property
    def enabled(self) -> bool:
        return bool(self.host and self.from_address and self.allowed_recipients)


class TeamsSettings(BaseSettings):
    """A Microsoft Teams channel, reached through a Workflows (Power Automate) webhook."""

    model_config = SettingsConfigDict(env_prefix="TEAMS_", **_COMMON)

    webhook_url: SecretStr | None = Field(
        default=None,
        description="URL from the Teams workflow 'Post to a channel when a webhook request is received'. It is a secret.",
    )
    announce_webhook_url: SecretStr | None = Field(
        default=None,
        description="URL of a second workflow that posts the start-of-run message with an @channel mention "
                    "(through Graph, as a user). Optional; it is a secret.",
    )
    alert_rule_webhook_url: SecretStr | None = Field(
        default=None,
        description="URL of a workflow for a separate channel that receives the alert rule cards "
                    "(proposals and rule changes). Optional; without it they go to webhook_url. It is a secret.",
    )
    title_prefix: str = "[AI triage]"
    timeout_seconds: float = 30.0

    @field_validator("webhook_url", "announce_webhook_url", "alert_rule_webhook_url")
    @classmethod
    def require_https(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and not value.get_secret_value().lower().startswith("https://"):
            raise ValueError("Teams webhook URLs must be https:// URLs.")
        return value

    @property
    def enabled(self) -> bool:
        return self.webhook_url is not None

    @property
    def announce_enabled(self) -> bool:
        return self.enabled and self.announce_webhook_url is not None


class MitreSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MITRE_", **_COMMON)

    attack_url: str = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    cache_path: Path = Path.home() / ".cache" / "logpoint-mcp" / "enterprise-attack.json"
    cache_max_age_days: int = 30
    # Logpoint identifies ATT&CK tags on alert rules by md5("<technique id> <technique name> <tactic name>"), with
    # names from its own ATT&CK release. Names change between releases, so tags are computed from a pinned one.
    # v18.1 reproduced every tag hash used by the live rules (2026-11-02); `master` did not.
    logpoint_attack_url: str = (
        "https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v18.1/enterprise-attack/enterprise-attack.json"
    )
    logpoint_cache_path: Path = Path.home() / ".cache" / "logpoint-mcp" / "enterprise-attack-logpoint.json"


class Settings(BaseModel):
    logpoint: LogpointSettings
    server: ServerSettings
    virustotal: VirusTotalSettings
    abuseipdb: AbuseIPDBSettings
    misp: MISPSettings
    jira: JiraSettings
    smtp: SMTPSettings
    mitre: MitreSettings
    teams: TeamsSettings = Field(default_factory=TeamsSettings)
    ndr: NDRSettings = Field(default_factory=NDRSettings)

    @model_validator(mode="after")
    def _alert_rule_write_scope(self) -> Settings:
        """Alert rule writes need the `alertrules:write` JWT scope; ask for it only when they are enabled."""
        scopes = self.logpoint.jwt_scope.split()
        if self.server.allow_alert_rule_writes and "alertrules:write" not in scopes:
            self.logpoint.jwt_scope = " ".join([*scopes, "alertrules:write"])
        return self

    @classmethod
    def load(cls) -> Settings:
        """Read every section from the environment. Raises pydantic.ValidationError if required values are missing."""
        return cls(
            logpoint=LogpointSettings(),
            server=ServerSettings(),
            virustotal=VirusTotalSettings(),
            abuseipdb=AbuseIPDBSettings(),
            misp=MISPSettings(),
            jira=JiraSettings(),
            smtp=SMTPSettings(),
            mitre=MitreSettings(),
            teams=TeamsSettings(),
            ndr=NDRSettings(),
        )
