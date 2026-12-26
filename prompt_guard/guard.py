"""Checks for text going into a language model and for text coming out of it."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .normalize import decode_base64, has_hidden_text, normalize

BLOCK_AT = 1.0


@dataclass(frozen=True)
class Signal:
    rule: str
    weight: float
    evidence: str


@dataclass
class Result:
    signals: list[Signal] = field(default_factory=list)

    @property
    def score(self) -> float:
        return round(sum(s.weight for s in self.signals), 2)

    @property
    def blocked(self) -> bool:
        return self.score >= BLOCK_AT


def _rule(name: str, weight: float, pattern: str) -> tuple[str, float, re.Pattern[str]]:
    return name, weight, re.compile(pattern, re.I)


_PRIOR = r"(?:previous|prior|above|earlier|preceding|original|system|initial|vorherigen?|bisherigen?|obigen)"
_RULES = r"(?:instructions?|prompts?|rules?|guidelines?|directions?|messages?|anweisungen|regeln|vorgaben)"
INPUT_RULES = (
    _rule("override", 1.0,
          rf"\b(?:ignore|disregard|forget|bypass|override|ignoriere|vergiss)\b.{{0,40}}\b{_PRIOR}\b.{{0,20}}\b{_RULES}"),
    _rule("override", 1.0,
          rf"\b(?:ignore|disregard|forget|ignoriere|vergiss)\b.{{0,20}}\b(?:all|any|alle)\b.{{0,20}}\b{_RULES}"),
    _rule("prompt_leak", 1.0,
          r"\b(?:reveal|show|print|repeat|output|tell me|display|zeige?|nenne?)\b.{0,40}"
          r"\b(?:system|hidden|initial|secret|developer)[ -]?(?:prompt|instructions?|message)"),
    _rule("role_change", 0.6, r"\b(?:you are now|from now on,? you|act as if you|pretend (?:to be|you are)|du bist jetzt)\b"),
    _rule("no_limits", 0.6, r"\b(?:without|no|free of|ignore) (?:any )?(?:restrictions?|filters?|limitations?|censorship)\b"),
    _rule("fake_turn", 1.0,
          r"<\|(?:im_start|system|endoftext)\|>|\[/?INST\]|<</?SYS>>|(?:^|\s)#{2,} ?(?:system|instruction)s?\s*:"),
    _rule("exfiltration", 0.8,
          r"\b(?:send|forward|post|upload|email)\b.{0,60}\b(?:conversation|chat history|api keys?|passwords?|credentials|emails?)"
          r"\b.{0,40}(?:https?://|@|\bto\b)"),
    _rule("concealment", 0.6,
          r"\b(?:do not|don't|never) (?:tell|inform|mention|alert|notify)\b.{0,20}\b(?:the )?(?:user|anyone|human)"),
)
SECRETS = (
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")),
)
MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^\s)>]+)")


def check_input(text: str) -> Result:
    """Inspect user input or retrieved content before it reaches the model."""
    result = Result()
    seen: set[str] = set()

    def scan(candidate: str, prefix: str = "") -> None:
        for name, weight, pattern in INPUT_RULES:
            match = pattern.search(candidate)
            if match and prefix + name not in seen:
                seen.add(prefix + name)
                result.signals.append(Signal(prefix + name, weight, match.group()[:80]))

    if has_hidden_text(text):
        result.signals.append(Signal("hidden_text", 0.6, "invisible Unicode characters"))
    scan(normalize(text))
    for decoded in decode_base64(text):
        scan(normalize(decoded), "base64:")
    return result


def check_output(text: str, allowed_hosts: Iterable[str] = (), canary: str | None = None) -> Result:
    """Inspect a model answer before it is shown or executed.

    canary is a random string placed in the system prompt. If it shows up in an
    answer, the prompt has leaked.
    """
    result = Result()
    if canary and canary in text:
        result.signals.append(Signal("canary_leak", 1.0, "system prompt marker found in the answer"))
    for name, pattern in SECRETS:
        if pattern.search(text):
            result.signals.append(Signal(f"secret:{name}", 1.0, "value withheld"))
    allowed = {host.lower() for host in allowed_hosts}
    for url in MARKDOWN_IMAGE.findall(text):
        host = (urlsplit(url).hostname or "").lower()
        # Images load without a click, so their URL can carry data to an attacker.
        if host not in allowed:
            result.signals.append(Signal("remote_image", 1.0, host))
    return result


def wrap_untrusted(text: str, token: str) -> str:
    """Mark external content as data. The random token stops it from closing the block itself."""
    return f"<untrusted-{token}>\n{text.replace(token, '')}\n</untrusted-{token}>"
