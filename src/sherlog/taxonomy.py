"""Load and query ``taxonomy.yaml`` (canonical type ids)."""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sherlog.models import PhysicalType

_ID = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")
NEW_PREFIX = "new:"


class TaxonomyEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    label: str
    aliases: list[str] = Field(default_factory=list)
    physical: list[PhysicalType] = Field(default_factory=list)
    default_parser: str


class Taxonomy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int
    categories: dict[str, str]
    types: list[TaxonomyEntry]

    @model_validator(mode="after")
    def _check(self) -> Taxonomy:
        seen: set[str] = set()
        for t in self.types:
            if not _ID.match(t.id):
                raise ValueError(f"bad taxonomy id {t.id!r}")
            if t.id in seen:
                raise ValueError(f"duplicate taxonomy id {t.id!r}")
            if t.category not in self.categories:
                raise ValueError(f"{t.id}: unknown category {t.category!r}")
            if t.id.split(".")[0] not in (t.category, *self.categories):
                raise ValueError(f"{t.id}: id root is not a category")
            seen.add(t.id)
        return self

    def get(self, type_id: str) -> TaxonomyEntry | None:
        return next((t for t in self.types if t.id == type_id), None)

    def is_valid_answer(self, type_id: str) -> bool:
        """A known id, or ``new:<proposed.id>``."""
        if type_id.startswith(NEW_PREFIX):
            return bool(_ID.match(type_id[len(NEW_PREFIX) :]))
        return self.get(type_id) is not None

    def branch(self, type_id: str) -> list[TaxonomyEntry]:
        """Entries sharing the first two id segments (``log.syslog.*`` for ``log.syslog.x``)."""
        prefix = ".".join(type_id.split(".")[:2])
        return [t for t in self.types if t.id == prefix or t.id.startswith(prefix + ".")]

    def parsers(self) -> set[str]:
        return {t.default_parser for t in self.types}


class SignatureMap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int
    map: dict[str, list[str]] = Field(default_factory=dict)

    def check(self, taxonomy: Taxonomy) -> list[str]:
        """Problems: unknown taxonomy ids and malformed signature ids."""
        problems = []
        for sig, ids in self.map.items():
            if ":" not in sig:
                problems.append(f"{sig}: signature id must be '<source>:<id>'")
            problems += [f"{sig} -> {t}: not in taxonomy" for t in ids if not taxonomy.get(t)]
        return problems


def default_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "taxonomy.yaml"


@cache
def load_taxonomy(path: str | None = None) -> Taxonomy:
    p = Path(path) if path else default_path()
    return Taxonomy.model_validate(yaml.safe_load(p.read_text()))


@cache
def load_signature_map(path: str | None = None) -> SignatureMap:
    p = Path(path) if path else default_path().with_name("signature_map.yaml")
    return SignatureMap.model_validate(yaml.safe_load(p.read_text()))
