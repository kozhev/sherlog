"""Streaming structural JSON walk: one document vs many, top-level keys, record arrays.

Only structure is tracked (brackets, keys, commas outside strings). Arrays that are not
inside another array (``$``, ``$.Records``, ``$.data.messages``) get an element count:
that array is usually the records. Bounded by a character budget; past it the counts
are lower bounds (``complete: false``).
"""

from __future__ import annotations

import json
import re

# Unrolled string pattern: much faster than an alternation per character.
_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"(\s*:)?|[{}\[\],]|"', re.DOTALL)
_NOT_JSON = re.compile(r"[^\s{}\[\],:0-9eE.+\-truefalsn]")
MAX_CARRY = 8 * 1024 * 1024
MAX_KEYS = 64
MAX_ARRAYS = 32


class _Frame:
    __slots__ = ("count", "deep", "kind", "path", "pending_key", "sink", "tracked")

    def __init__(self, kind: str, path: str, tracked: dict | None, sink: list | None):
        self.kind = kind
        self.path = path
        self.pending_key: str | None = None
        self.count = 0  # arrays: commas seen
        self.tracked = tracked  # arrays we report on
        self.sink = sink  # objects: where to record keys (top-level / first record)
        self.deep = "[]" in path  # inside a record: child paths are never tracked


class JsonScanner:
    def __init__(self, budget_chars: int):
        self.budget = budget_chars
        self.seen = 0
        self.stack: list[_Frame] = []
        self.valid = True
        self.reason: str | None = None
        self.top_values = 0
        self.top_type: str | None = None
        self.top_keys: list[str] = []
        self.arrays: dict[str, dict] = {}
        self.done = False  # stopped early: invalid, multi-value, or budget
        self.budget_hit = False
        self._carry = ""
        self._last_open_end: int | None = None  # for "[]" vs "[x]"
        self._prev_was_open_array = False

    # ------------------------------------------------------------------ feeding
    def feed(self, chunk: str) -> None:
        if self.done:
            return
        if self.seen + len(chunk) > self.budget:
            chunk = chunk[: max(self.budget - self.seen, 0)]
            self.budget_hit = True
        self.seen += len(chunk)
        text = self._carry + chunk
        self._carry = ""
        end = self._scan(text)
        if end < len(text):
            self._carry = text[end:]
            if len(self._carry) > MAX_CARRY:
                self._fail("string longer than 8M characters")
        if self.budget_hit:
            self.done = True

    def _fail(self, reason: str) -> None:
        self.valid = False
        self.reason = reason
        self.done = True

    def _scan(self, text: str, final: bool = False) -> int:
        """Process tokens; return the index up to which text was consumed.

        Unless ``final``, a token that might continue in the next chunk is left unconsumed:
        an unterminated string, a string that may still be followed by ``:`` (a key), and
        a trailing number/literal fragment.
        """
        pos = 0
        last = len(text.rstrip())  # strings ending at/after this may be keys split from ":"
        for m in _TOKEN.finditer(text):
            if self.done:
                return len(text)
            gap = text[pos : m.start()]
            tok = m.group()
            if tok == '"':  # unterminated string: wait for more input
                if final:
                    self._fail("unterminated string")
                    return len(text)
                self._check_gap(gap)
                return m.start()
            if gap and not gap.isspace():
                self._check_gap(gap)
                self._value_started()
            c = tok[0]
            if c == '"' and m.group(1) is None and m.end() >= last and not final:
                return m.start()  # maybe a key whose ":" is in the next chunk
            pos = m.end()
            if c == '"':
                if m.group(1) is not None:
                    self._key(tok)
                else:
                    self._value_started()
            elif c in "{[":
                self._open(c)
            elif c in "}]":
                self._close(c)
            else:  # comma
                self._prev_was_open_array = False
                top = self.stack[-1] if self.stack else None
                if top is None:
                    self._fail("comma at top level")
                elif top.kind == "[":
                    top.count += 1
        tail = text[pos:]
        # Keep a trailing number/literal fragment for the next chunk; whitespace is consumed.
        stripped = tail.rstrip()
        if stripped and len(tail) == len(stripped) and not final:
            start = len(text) - len(tail)
            return start
        if stripped:
            self._check_gap(stripped)
            self._value_started()
        return len(text)

    def _check_gap(self, gap: str) -> None:
        if _NOT_JSON.search(gap):
            self._fail("non-JSON characters outside strings")

    # ------------------------------------------------------------------ events
    def _value_started(self) -> None:
        if not self.stack:
            if self.top_values >= 1:
                self.top_values += 1
                self.done = True  # several top-level values: JSON lines (decided elsewhere)
            return
        if self._prev_was_open_array:
            self._prev_was_open_array = False
            top = self.stack[-1]
            if top.tracked is not None:
                top.tracked["nonempty"] = True

    def _key(self, tok: str) -> None:
        top = self.stack[-1] if self.stack else None
        if top is None or top.kind != "{":
            self._fail("key outside an object")
            return
        if top.deep and top.sink is None:
            return  # key text not needed: nothing below a record is tracked
        raw = tok[: tok.rindex('"') + 1]
        try:
            key = json.loads(raw) if "\\" in raw else raw[1:-1]
        except ValueError:
            key = raw[1:-1]
        top.pending_key = key
        if top.sink is not None and len(top.sink) < MAX_KEYS and key not in top.sink:
            top.sink.append(key)

    def _open(self, c: str) -> None:
        parent = self.stack[-1] if self.stack else None
        if parent is None:
            if self.top_values >= 1:
                self.top_values += 1
                self.done = True
                return
            path = "$"
            self.top_type = "object" if c == "{" else "array"
        elif parent.deep:
            path = parent.path + ".*"
        elif parent.kind == "{":
            path = f"{parent.path}.{parent.pending_key}"
        else:
            path = f"{parent.path}[]"
        if parent is not None and parent.kind == "[" and parent.tracked is not None:
            parent.tracked["nonempty"] = True
        self._prev_was_open_array = False
        tracked = None
        sink = None
        if c == "[":
            if "[]" not in path and len(self.arrays) < MAX_ARRAYS:
                tracked = self.arrays.setdefault(
                    path,
                    {
                        "path": path,
                        "commas": 0,
                        "nonempty": False,
                        "first_keys": [],
                        "closed": False,
                    },
                )
            self._prev_was_open_array = True
        else:
            if parent is None:
                sink = self.top_keys
            elif (
                parent.kind == "["
                and parent.tracked is not None
                and parent.count == 0
                and not parent.tracked["first_keys"]
            ):
                sink = parent.tracked["first_keys"]  # keys of the first record
        frame = _Frame(c, path, tracked, sink)
        self.stack.append(frame)

    def _close(self, c: str) -> None:
        if not self.stack:
            self._fail("unbalanced close")
            return
        frame = self.stack.pop()
        if (frame.kind == "{") != (c == "}"):
            self._fail("mismatched brackets")
            return
        if frame.tracked is not None:
            frame.tracked["commas"] = frame.count
            frame.tracked["closed"] = True
        self._prev_was_open_array = False
        if not self.stack:
            self.top_values += 1
        elif self.stack[-1].kind == "[" and self.stack[-1].tracked is not None:
            self.stack[-1].tracked["nonempty"] = True

    # ------------------------------------------------------------------ results
    def finish(self) -> None:
        if self._carry and not self.done:
            carry, self._carry = self._carry, ""
            self._scan(carry, final=True)

    def summary(self) -> dict:
        open_frames = {f.path: f for f in self.stack}
        arrays = []
        for a in self.arrays.values():
            commas = a["commas"]
            frame = open_frames.get(a["path"])
            if frame is not None:
                commas = frame.count
            count = commas + 1 if (a["nonempty"] or commas) else 0
            arrays.append(
                {
                    "path": a["path"],
                    "count": count,
                    "count_complete": a["closed"],
                    "first_record_keys": a["first_keys"],
                }
            )
        arrays.sort(key=lambda a: (-a["count"], a["path"]))
        best = arrays[0] if arrays and arrays[0]["count"] > 0 else None
        return {
            "form": "document",
            "top_type": self.top_type,
            "top_level_keys": self.top_keys,
            "arrays": arrays[:5],
            "records_path": best["path"] if best else None,
            "records_count": best["count"] if best else None,
            "records_count_complete": bool(best and best["count_complete"]),
            "chars_scanned": self.seen,
        }

    @property
    def complete_document(self) -> bool:
        return self.valid and self.top_values == 1 and not self.stack
