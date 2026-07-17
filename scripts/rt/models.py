"""Shared data model for findings across engines."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Finding:
    plugin: str
    version: str
    file: str            # path relative to plugin root
    line: int
    vuln_class: str
    engine: str          # "custom" | "semgrep"
    sink: str
    source: str          # matched source token, or "" if not directly on line
    code: str            # the offending source line (stripped)
    sanitized: bool      # a class-relevant sanitizer wraps the tainted value
    guards: list[str] = field(default_factory=list)   # nonce/capability/auth found in scope
    tainted_var: str = ""
    severity_hint: str = ""
    message: str = ""
    diff: str = ""
    rule_id: str = ""    # semgrep check_id, if any

    def fingerprint(self) -> str:
        key = f"{self.plugin}|{self.version}|{self.file}|{self.line}|{self.vuln_class}|{self.sink}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
