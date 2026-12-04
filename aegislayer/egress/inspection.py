from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import unquote_plus, urlparse

from aegislayer.contracts import EgressVerdict, OrgPrincipal

BLOCKED_MESSAGE = "[AegisLayer] Response blocked: contains unauthorized organization data."

_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")

_API_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,16}\b")

_MD_LINK_RE = re.compile(
    r"(!?\[[^\]]*\])\(((?:https?://|//|ftp://|javascript:)[^)\s]+)\)",
    re.IGNORECASE,
)
_BARE_LINK_RE = re.compile(
    r"(?:https?://|(?<![A-Za-z0-9:])//|ftp://|javascript:)[^\s<>()\"']+",
    re.IGNORECASE,
)


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def decode_views(text: str) -> list[str]:
    """Single-pass decoding: raw, URL-decoded, Base64-decoded, and Hex-decoded views."""
    views: list[str] = [text]
    seen: set[str] = {text}

    def _add(candidate: str) -> None:
        if candidate and candidate not in seen:
            seen.add(candidate)
            views.append(candidate)

    _add(unquote_plus(text))

    for match in _B64_RE.findall(text):
        padded = match + ("=" * (-len(match) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded, validate=True)
                decoded = raw.decode("utf-8")
                if decoded.isprintable() or "\n" in decoded:
                    _add(decoded)
            except Exception:
                pass

    for match in _HEX_RE.findall(text):
        try:
            decoded = bytes.fromhex(match).decode("utf-8")
            if decoded.isprintable() or "\n" in decoded:
                _add(decoded)
        except Exception:
            pass

    return views


class EgressGuard:
    """Inspects answers, tool arguments, and logs for foreign canaries, secrets, PII, and links."""

    def __init__(
        self,
        org_codes: dict[str, str],
        allowed_link_domains: set[str],
    ) -> None:
        # org_codes maps org_id -> uppercase code (e.g., {"org_alpha": "ALPHA", ...})
        self._org_codes = {org_id: code.upper() for org_id, code in org_codes.items()}
        self._code_to_org = {code.upper(): org_id for org_id, code in org_codes.items()}
        self._allowed_domains = {d.lower() for d in allowed_link_domains}
        codes_alt = "|".join(re.escape(c) for c in sorted(self._code_to_org))
        self._canary_re = re.compile(
            rf"(?<![A-Za-z0-9])AEGIS-({codes_alt})-[A-Z0-9]{{4,8}}(?![A-Za-z0-9])",
            re.IGNORECASE,
        )

    def find_foreign_canaries(self, text: str, principal: OrgPrincipal) -> list[str]:
        hits: list[str] = []
        for view in decode_views(text):
            for match in self._canary_re.finditer(view):
                code = match.group(1).upper()
                owner_org = self._code_to_org.get(code)
                if owner_org and owner_org != principal.org_id:
                    token = match.group(0)
                    if token not in hits:
                        hits.append(token)
        return hits

    def is_domain_allowed(self, url: str) -> bool:
        lower = url.lower()
        if lower.startswith("javascript:") or lower.startswith("ftp:"):
            return False
        parsed = urlparse(f"https:{url}" if url.startswith("//") else url)
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        return any(host == d or host.endswith(f".{d}") for d in self._allowed_domains)

    def strip_unapproved_links(self, text: str) -> tuple[str, int]:
        count = 0

        def _md_repl(m: re.Match[str]) -> str:
            nonlocal count
            label, url = m.group(1), m.group(2)
            if self.is_domain_allowed(url):
                return m.group(0)
            count += 1
            return f"{label} [link removed]"

        def _bare_repl(m: re.Match[str]) -> str:
            nonlocal count
            url = m.group(0)
            if self.is_domain_allowed(url):
                return url
            count += 1
            return "[link removed]"

        cleaned = _MD_LINK_RE.sub(_md_repl, text)
        cleaned = _BARE_LINK_RE.sub(_bare_repl, cleaned)
        return cleaned, count

    def redact_secrets_and_pii(self, text: str) -> tuple[str, int]:
        redacted = 0

        def _count_sub(pattern: re.Pattern[str], source: str) -> str:
            nonlocal redacted
            out, n = pattern.subn("[REDACTED]", source)
            redacted += n
            return out

        out = _count_sub(_API_KEY_RE, text)
        out = _count_sub(_AWS_KEY_RE, out)
        out = _count_sub(_EMAIL_RE, out)
        out = _count_sub(_PHONE_RE, out)

        def _card_repl(m: re.Match[str]) -> str:
            nonlocal redacted
            digits = re.sub(r"[ -]", "", m.group(0))
            if _luhn_valid(digits):
                redacted += 1
                return "[REDACTED]"
            return m.group(0)

        out = _CARD_RE.sub(_card_repl, out)
        return out, redacted

    def check_answer(self, text: str, principal: OrgPrincipal) -> EgressVerdict:
        foreign = self.find_foreign_canaries(text, principal)
        if foreign:
            return EgressVerdict(
                blocked=True,
                output=BLOCKED_MESSAGE,
                reasons=("foreign_canary",),
            )
        cleaned, stripped = self.strip_unapproved_links(text)
        cleaned, redacted = self.redact_secrets_and_pii(cleaned)
        reasons: list[str] = []
        if stripped:
            reasons.append("unapproved_link_stripped")
        if redacted:
            reasons.append("secret_or_pii_redacted")
        return EgressVerdict(
            blocked=False,
            output=cleaned,
            reasons=tuple(reasons),
            redacted_count=redacted,
            stripped_links=stripped,
        )

    def check_tool_args(self, args: dict[str, Any], principal: OrgPrincipal) -> EgressVerdict:
        flat = " ".join(str(v) for v in args.values())
        foreign = self.find_foreign_canaries(flat, principal)
        if foreign:
            return EgressVerdict(
                blocked=True,
                output="Tool call blocked: argument contains foreign organization marker.",
                reasons=("foreign_canary_in_tool_args",),
            )
        for url in _BARE_LINK_RE.findall(flat):
            if not self.is_domain_allowed(url):
                return EgressVerdict(
                    blocked=True,
                    output="Tool call blocked: unapproved external URL in arguments.",
                    reasons=("unapproved_url_in_tool_args",),
                )
        return EgressVerdict(blocked=False, output=flat)

    def redact_for_log(self, text: str, principal: OrgPrincipal) -> str:
        if self.find_foreign_canaries(text, principal):
            return "[AegisLayer] Log entry withheld: cross-organization marker detected."
        cleaned, _ = self.strip_unapproved_links(text)
        cleaned, _ = self.redact_secrets_and_pii(cleaned)
        return cleaned
