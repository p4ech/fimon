"""Configuration in TOML."""
import tomllib
from dataclasses import dataclass, field


@dataclass
class Config:
    database: str = "fimon.db"
    paths: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    critical: list = field(default_factory=list)


def load_config(path):
    with open(path, "rb") as f:
        data = tomllib.load(f).get("fimon", {})
    unknown = set(data) - {"database", "paths", "exclude", "critical"}
    if unknown:
        raise ValueError(f"unknown option(s) in [fimon]: {', '.join(sorted(unknown))}")
    return Config(**data)
