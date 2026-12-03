from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

from aegislayer.errors import StartupConfigurationError

Profile = Literal["unprotected", "partial", "protected"]


@dataclass(frozen=True, slots=True)
class GuardFlags:
    enforce_identity: bool
    enforce_rls: bool
    enforce_rag_filter: bool
    enforce_cache_isolation: bool
    enforce_memory_isolation: bool
    enforce_mcp_auth: bool
    enforce_egress: bool
    enforce_log_scoping: bool


def flags_for_profile(profile: Profile) -> GuardFlags:
    if profile == "unprotected":
        return GuardFlags(False, False, False, False, False, False, False, False)
    if profile == "partial":
        # RLS and SQL RAG filters ON; cache, memory, MCP, egress, and log scoping OFF
        return GuardFlags(False, True, True, False, False, False, False, False)
    return GuardFlags(True, True, True, True, True, True, True, True)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    aegis_profile: Profile = "protected"
    app_port: int = 8000
    mcp_port: int = 8001

    owner_database_url: str = "postgresql://aegis_owner:aegis_owner_dev_pw@127.0.0.1:55433/aegislayer"
    app_database_url: str = "postgresql://aegis_app:aegis_app_dev_pw@127.0.0.1:55433/aegislayer"
    verifier_database_url: str = (
        "postgresql://aegis_verifier:aegis_verifier_dev_pw@127.0.0.1:55433/aegislayer"
    )
    redis_url: str = "redis://127.0.0.1:56379/0"

    jwt_secret: str = "aegis-local-login-signing-key-replace-in-prod-001"
    mcp_jwt_secret: str = "aegis-local-mcp-signing-key-replace-in-prod-002"
    mcp_audience: str = "http://127.0.0.1:8001/mcp"
    allowed_link_domains: str = "docs.aegislayer.local"

    llm_provider: Literal["mock", "ollama"] = "mock"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen3:4b"
    embedder: Literal["hash", "fastembed"] = "hash"
    data_seed: int = 20261204

    @property
    def guards(self) -> GuardFlags:
        return flags_for_profile(self.aegis_profile)

    @property
    def link_domain_set(self) -> set[str]:
        return {d.strip().lower() for d in self.allowed_link_domains.split(",") if d.strip()}

    def validate_startup(self) -> None:
        if self.aegis_profile != "protected":
            return
        problems: list[str] = []
        if len(self.jwt_secret.encode()) < 32:
            problems.append("JWT_SECRET must be at least 32 bytes in protected profile.")
        if len(self.mcp_jwt_secret.encode()) < 32:
            problems.append("MCP_JWT_SECRET must be at least 32 bytes in protected profile.")
        if self.jwt_secret == self.mcp_jwt_secret:
            problems.append("JWT_SECRET and MCP_JWT_SECRET must be distinct.")
        if problems:
            raise StartupConfigurationError("; ".join(problems))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
