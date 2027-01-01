from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, PositiveFloat, PositiveInt, field_validator, model_validator

from vcw.utils.errors import InputError

MIN_ADAPTER_TIMEOUT_MIN = 50  # each try brings a deployment up


class ConfigError(InputError):
    pass


class SettingsModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Paths(SettingsModel):
    run_root: Path
    repo_cache: Path
    data: Path
    subnet_locks: Path


class Provider(SettingsModel):
    model: str = Field(min_length=1)
    env: dict[str, str] = {}
    secret_env: dict[str, str] = {}  # file holding the value: wins over env
    no_images: bool = False

    @field_validator("env", "secret_env", mode="before")
    @classmethod
    def _none_is_empty(cls, v):
        return {} if v is None else v

    def session_env(self) -> dict[str, str]:
        env = dict(self.env)
        for name, path in self.secret_env.items():
            try:
                env[name] = Path(path).read_text(encoding="utf-8").strip()
            except OSError as e:
                raise ConfigError(f"secret_env {name}: cannot read {path}: {e.strerror}") from None
        return env


class Role(SettingsModel):
    provider: str
    effort: Optional[Literal["low", "medium", "high", "xhigh", "max"]] = None
    timeout_min: PositiveFloat


class Roles(SettingsModel):
    mapper: Role
    adapter: Role


class Settings(SettingsModel):
    paths: Paths
    helper_image: Optional[str]
    concurrency: PositiveInt
    providers: dict[str, Provider]
    roles: Roles

    @model_validator(mode="after")
    def _known_providers(self) -> "Settings":
        for name, role in self.roles:
            if role.provider not in self.providers:
                raise ValueError(f"roles.{name}: unknown provider {role.provider!r}")
        if self.roles.adapter.provider != self.roles.mapper.provider:
            raise ValueError("roles.adapter.provider: the mapper and the adapters run in one session and must name "
                             "the same provider")
        if self.roles.adapter.timeout_min < MIN_ADAPTER_TIMEOUT_MIN:
            raise ValueError(f"roles.adapter.timeout_min: at least {MIN_ADAPTER_TIMEOUT_MIN}, since each try brings "
                             f"a deployment up")
        return self
