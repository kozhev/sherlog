"""Identify (stage 1a) v0: one model call, Pydantic validation, one retry, quick checks.

The model proposes; code verifies what is cheap to verify now (full verify.py in M3):
- evidence quotes are verbatim substrings of what the model was shown
- type_id exists in the taxonomy (or is a well-formed new:*)
- the timestamp regex compiles and matches the sample lines that carry a timestamp
- category comes from the taxonomy, never from the model
Each failed check lowers verified_confidence; nothing is hidden. A backend error, or no
valid answer after one retry, raises ModelError: there is no "unidentified" placeholder.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

from pydantic import ValidationError

from sherlog.identify.prompt import (
    PROMPT_VERSION,
    IdentifyAnswer,
    output_schema,
    report_for_prompt,
    system_prompt,
    user_prompt,
)
from sherlog.llm.client import Model, ModelError, ModelRequest, ModelResponse
from sherlog.models import (
    ContentShare,
    Evidence,
    FieldHint,
    Identification,
    ParserRecommendation,
    PeekReport,
    TimestampInfo,
    VerificationCheck,
)
from sherlog.taxonomy import NEW_PREFIX, Taxonomy, load_taxonomy

IDENTIFY_VERSION = "identify-0.1"
FAILED_CHECK_FACTOR = 0.7


@dataclass
class IdentifyTrace:
    """Everything needed to explain the result (written to the run directory)."""

    requests: list[ModelRequest] = field(default_factory=list)
    responses: list[ModelResponse] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _sample_lines(report: PeekReport) -> list[str]:
    s = report.samples
    return [x.text for x in s.head + [y for w in s.middle for y in w] + s.tail if x.text]


def _shown_texts(prompt: str, report: PeekReport) -> str:
    """The prompt as sent, plus the decoded string values of the report it embeds: the
    report is JSON-encoded, so a quote copied from a value has no JSON escapes."""
    values: list[str] = []

    def walk(node) -> None:
        if isinstance(node, str):
            values.append(node)
        elif isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(report_for_prompt(report))
    return "\n".join([prompt, *values])


def verify(
    answer: IdentifyAnswer, prompt: str, report: PeekReport, taxonomy: Taxonomy
) -> list[VerificationCheck]:
    shown = _shown_texts(prompt, report)
    checks: list[VerificationCheck] = []
    for i, ev in enumerate(answer.evidence):
        ok = bool(ev.quoted_sample) and ev.quoted_sample in shown
        checks.append(
            VerificationCheck(
                name=f"evidence[{i}] verbatim",
                passed=ok,
                detail="" if ok else f"not found in the prompt: {ev.quoted_sample[:120]!r}",
            )
        )
    known = taxonomy.is_valid_answer(answer.type_id)
    checks.append(
        VerificationCheck(
            name="type_id in taxonomy", passed=known, detail="" if known else answer.type_id
        )
    )
    ts = answer.timestamp
    if ts is not None:
        try:
            rx = re.compile(ts.regex)
        except re.error as exc:
            checks.append(
                VerificationCheck(name="timestamp regex compiles", passed=False, detail=str(exc))
            )
        else:
            lines = _sample_lines(report)
            if lines:  # binary formats have no text lines: the check does not apply
                hits = sum(1 for line in lines if rx.search(line))
                checks.append(
                    VerificationCheck(
                        name="timestamp regex matches samples",
                        passed=hits / len(lines) >= 0.5,
                        detail=f"{hits}/{len(lines)} sample lines",
                    )
                )
            checks.append(
                VerificationCheck(
                    name="timestamp example verbatim",
                    passed=ts.example in shown,
                    detail="" if ts.example in shown else repr(ts.example[:80]),
                )
            )
    if answer.content_mix:
        total = sum(x.share for x in answer.content_mix)
        checks.append(
            VerificationCheck(
                name="content_mix sums to ~1", passed=0.9 <= total <= 1.1, detail=f"{total:.2f}"
            )
        )
    return checks


def _category(type_id: str, taxonomy: Taxonomy) -> str:
    entry = taxonomy.get(type_id)
    if entry:
        return entry.category
    root = type_id.removeprefix(NEW_PREFIX).split(".")[0]
    return root if root in taxonomy.categories else "generic"


def cache_key(report: PeekReport, model_name: str, taxonomy: Taxonomy) -> str:
    """Same request, same identification: the exact prompts, the model and this code's
    version. A file already identified (in any case) is then not paid for again."""
    blob = json.dumps([IDENTIFY_VERSION, model_name, system_prompt(taxonomy), user_prompt(report)])
    return hashlib.sha256(blob.encode()).hexdigest()


def identify_report(
    report: PeekReport,
    model: Model,
    model_name: str,
    taxonomy: Taxonomy | None = None,
    trace: IdentifyTrace | None = None,
) -> Identification:
    """Stage 1a for one report. Never sees a directive."""
    taxonomy = taxonomy or load_taxonomy()
    trace = trace if trace is not None else IdentifyTrace()
    system = system_prompt(taxonomy)
    prompt = user_prompt(report)
    schema = output_schema()

    answer: IdentifyAnswer | None = None
    response: ModelResponse | None = None
    for attempt in range(2):  # one retry with the validation error
        request = ModelRequest(
            model=model_name,
            system=system,
            prompt=prompt,
            purpose="identify",
            key=report.sha256,
            output_schema=schema,
        )
        trace.requests.append(request)
        response = model.complete(request)  # a backend error (ModelError) propagates as-is
        trace.responses.append(response)
        try:
            answer = IdentifyAnswer.model_validate_json(response.text)
            break
        except ValidationError as exc:
            trace.errors.append(f"attempt {attempt + 1}: invalid answer: {exc}")
            prompt = (
                user_prompt(report)
                + f"\n\nYour previous answer was invalid:\n{exc}\nAnswer again, valid this time."
            )

    if answer is None:
        raise ModelError(
            f"{report.source_id}: no valid answer after 2 attempts; last error: {trace.errors[-1]}"
        )

    checks = verify(answer, prompt, report, taxonomy)
    failed = sum(1 for c in checks if not c.passed)
    confidence = min(max(answer.confidence, 0.0), 1.0)
    return Identification(
        source_id=report.source_id,
        sha256=report.sha256,
        type_id=answer.type_id,
        type_label=answer.type_label,
        category=_category(answer.type_id, taxonomy),
        vendor_product=answer.vendor_product,
        content_mix=[
            ContentShare(type_id=x.type_id, share=min(max(x.share, 0.0), 1.0))
            for x in answer.content_mix
        ],
        record_shape=answer.record_shape,
        record_boundary=answer.record_boundary,
        timestamp=TimestampInfo(**answer.timestamp.model_dump()) if answer.timestamp else None,
        field_hints=[FieldHint(name=f.name, example=f.example) for f in answer.field_hints],
        parser_recommendation=ParserRecommendation(
            parser=answer.parser, reason=answer.parser_reason
        ),
        evidence=[Evidence(claim=e.claim, quoted_sample=e.quoted_sample) for e in answer.evidence],
        questions_for_user=answer.questions_for_user,
        observations=answer.observations,
        confidence=confidence,
        verified_confidence=round(confidence * FAILED_CHECK_FACTOR**failed, 3),
        verification=checks,
        decided_by="model",
        model=response.model if response else model_name,
        prompt_version=PROMPT_VERSION,
        identify_version=IDENTIFY_VERSION,
    )
