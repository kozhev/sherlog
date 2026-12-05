"""Run directories: ``runs/<timestamp>-<id>/`` with one JSON file per artifact.

A trace must be enough to explain any result, so writers are dumb and complete:
reports go in as-is, model calls are appended to ``calls.jsonl`` verbatim.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from sherlog.llm.client import ModelRequest, ModelResponse

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(source_id: str, max_len: int = 120) -> str:
    """A directory name for a source id (paths and ``!/`` become ``__``)."""
    name = _SAFE.sub("_", source_id.replace("!/", "__").replace("/", "__")).strip("._")
    if len(name) > max_len:
        import hashlib

        digest = hashlib.sha256(source_id.encode()).hexdigest()[:10]
        name = f"{name[: max_len - 11]}-{digest}"
    return name or "source"


class RunDir:
    def __init__(self, root: str | Path = "runs", run_id: str | None = None):
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        self.run_id = run_id or f"{stamp}-{secrets.token_hex(3)}"
        self.path = Path(root) / self.run_id
        self.path.mkdir(parents=True, exist_ok=False)

    def source_dir(self, source_id: str) -> Path:
        d = self.path / "sources" / safe_name(source_id)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def write_json(self, relpath: str | Path, obj: BaseModel | dict | list) -> Path:
        target = self.path / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        data = obj.model_dump(mode="json") if isinstance(obj, BaseModel) else obj
        target.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False) + "\n")
        return target

    def write_text(self, relpath: str | Path, text: str) -> Path:
        target = self.path / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        return target

    def log_call(
        self,
        where: Path,
        request: ModelRequest,
        response: ModelResponse,
        elapsed_s: float | None = None,
    ) -> None:
        """Append one model call (exactly what was sent and received) to ``calls.jsonl``."""
        where.mkdir(parents=True, exist_ok=True)
        rec = {
            "request_digest": request.digest(),
            "request": request.model_dump(mode="json"),
            "response": response.model_dump(mode="json"),
            "elapsed_s": elapsed_s,
        }
        with (where / "calls.jsonl").open("a") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
