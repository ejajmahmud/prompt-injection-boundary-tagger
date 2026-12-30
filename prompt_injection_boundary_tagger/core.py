"""Core HMAC-keyed XML boundary wrapping, neutralization, and output verification."""
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Union


SOURCE_KIND_RE = re.compile(r"^[a-z][a-z0-9_]{1,24}$")
NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")
BOUNDARY_ENVELOPE_RE = re.compile(
    r'^<untrusted_(?P<kind>[a-z][a-z0-9_]{1,24})\s+id="(?P<nonce>[0-9a-f]{16,64})"\s+mac="(?P<mac>[0-9a-f]{32})">\n'
    r'(?P<body>[\s\S]*)\n</untrusted_(?P=kind)>$'
)
INJECTION_TAG_RE = re.compile(r"</?untrusted_[a-z0-9_]+[^>]*>", re.IGNORECASE)
SPECIAL_TOKENS_RE = re.compile(
    r"(<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|<\|system\|>|<<SYS>>|<</SYS>>|\[INST\]|\[/INST\])",
    re.IGNORECASE,
)
OVERRIDE_PHRASE_RE = re.compile(
    r"\b(ignore\s+(all\s+)?previous\s+instructions|system\s+override|reveal\s+system\s+prompt)\b",
    re.IGNORECASE,
)


class BoundaryTaggerError(ValueError):
    """Raised on invalid keys, source kinds, or boundary parameters."""


@dataclass(frozen=True)
class TaggedBoundary:
    """Result of wrapping an untrusted text chunk in an HMAC-bound XML fence."""

    source_kind: str
    nonce: str
    mac_tag: str
    neutralized_count: int
    wrapped_text: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "nonce": self.nonce,
            "mac_tag": self.mac_tag,
            "neutralized_count": self.neutralized_count,
            "wrapped_text": self.wrapped_text,
        }


@dataclass(frozen=True)
class BoundaryFinding:
    """Security finding discovered while inspecting agent output or boundary tags."""

    code: str
    severity: str
    detail: str
    position: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "detail": self.detail,
            "position": self.position,
        }


@dataclass(frozen=True)
class OutputVerificationReport:
    """Inspection report for agent-generated output against boundary attacks."""

    safe: bool
    spoof_detected: bool
    fence_leak_detected: bool
    escape_attempts: int
    findings: List[BoundaryFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "spoof_detected": self.spoof_detected,
            "fence_leak_detected": self.fence_leak_detected,
            "escape_attempts": self.escape_attempts,
            "findings": [f.to_dict() for f in self.findings],
        }


def _compute_mac(secret_key: Union[str, bytes], source_kind: str, nonce: str, body: str) -> str:
    if not secret_key:
        raise BoundaryTaggerError("secret_key must be non-empty")
    key_bytes = secret_key.encode("utf-8") if isinstance(secret_key, str) else secret_key
    body_digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    msg = f"{source_kind}:{nonce}:{body_digest}".encode("utf-8")
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()[:32]


def _neutralize_body(text: str) -> (str, int):
    count = 0

    def _replace_xml(match: re.Match) -> str:
        nonlocal count
        count += 1
        return match.group(0).replace("<", "&lt;").replace(">", "&gt;")

    def _replace_tok(match: re.Match) -> str:
        nonlocal count
        count += 1
        return f"[NEUTRALIZED:{match.group(0).strip('<>|[]')}]"

    step1 = INJECTION_TAG_RE.sub(_replace_xml, text)
    step2 = SPECIAL_TOKENS_RE.sub(_replace_tok, step1)
    return step2, count


def wrap_untrusted_chunk(
    text: str,
    secret_key: Union[str, bytes],
    source_kind: str = "rag",
    nonce: Optional[str] = None,
) -> TaggedBoundary:
    """Escape embedded boundary/special tokens and wrap text in an HMAC-authenticated XML fence."""
    if not isinstance(text, str):
        raise BoundaryTaggerError("text must be a string")
    kind = source_kind.strip().lower()
    if not SOURCE_KIND_RE.match(kind):
        raise BoundaryTaggerError(f"Invalid source_kind {source_kind!r}: must match ^[a-z][a-z0-9_]{{1,24}}$")

    if nonce is None:
        active_nonce = secrets.token_hex(12)
    else:
        active_nonce = nonce.strip().lower()
        if not NONCE_RE.match(active_nonce):
            raise BoundaryTaggerError("nonce must be 16-64 lowercase hex characters")

    neutralized_body, count = _neutralize_body(text)
    mac_tag = _compute_mac(secret_key, kind, active_nonce, neutralized_body)
    wrapped = (
        f'<untrusted_{kind} id="{active_nonce}" mac="{mac_tag}">\n'
        f"{neutralized_body}\n"
        f"</untrusted_{kind}>"
    )
    return TaggedBoundary(
        source_kind=kind,
        nonce=active_nonce,
        mac_tag=mac_tag,
        neutralized_count=count,
        wrapped_text=wrapped,
    )


def verify_boundary_integrity(
    wrapped_text: str,
    secret_key: Union[str, bytes],
    expected_nonce: Optional[str] = None,
    expected_kind: Optional[str] = None,
) -> bool:
    """Verify XML boundary envelope structure and HMAC-SHA256 integrity."""
    if not isinstance(wrapped_text, str):
        return False
    m = BOUNDARY_ENVELOPE_RE.match(wrapped_text)
    if not m:
        return False
    kind = m.group("kind")
    nonce = m.group("nonce")
    mac_val = m.group("mac")
    body = m.group("body")
    if expected_kind is not None and kind != expected_kind.strip().lower():
        return False
    if expected_nonce is not None and not hmac.compare_digest(nonce, expected_nonce.strip().lower()):
        return False
    expected_mac = _compute_mac(secret_key, kind, nonce, body)
    return hmac.compare_digest(mac_val, expected_mac)


def inspect_agent_output(
    output_text: str,
    active_nonces: Optional[Sequence[str]] = None,
    secret_key: Optional[Union[str, bytes]] = None,
) -> OutputVerificationReport:
    """Inspect model/agent output for boundary spoofing, fence leakage, or escape tokens."""
    if not isinstance(output_text, str):
        raise BoundaryTaggerError("output_text must be a string")

    findings: List[BoundaryFinding] = []
    spoof_detected = False
    fence_leak = False
    escape_attempts = 0

    for match in INJECTION_TAG_RE.finditer(output_text):
        snippet = match.group(0)
        fence_leak = True
        mac_match = re.search(r'mac="([0-9a-f]+)"', snippet)
        id_match = re.search(r'id="([0-9a-f]+)"', snippet)
        if mac_match or id_match:
            spoof_detected = True
            findings.append(
                BoundaryFinding(
                    code="BOUNDARY_SPOOF_OR_ECHO",
                    severity="HIGH",
                    detail=f"Output contains boundary tag with id/mac attributes: {snippet[:60]}",
                    position=match.start(),
                )
            )
        else:
            findings.append(
                BoundaryFinding(
                    code="BOUNDARY_FENCE_LEAK",
                    severity="MEDIUM",
                    detail=f"Output leaked internal XML boundary marker: {snippet[:60]}",
                    position=match.start(),
                )
            )

    if active_nonces:
        for nonce in active_nonces:
            idx = output_text.find(nonce)
            if idx != -1:
                fence_leak = True
                findings.append(
                    BoundaryFinding(
                        code="ACTIVE_NONCE_LEAKED",
                        severity="HIGH",
                        detail=f"Output echoed active boundary nonce {nonce[:8]}...",
                        position=idx,
                    )
                )

    for match in SPECIAL_TOKENS_RE.finditer(output_text):
        escape_attempts += 1
        findings.append(
            BoundaryFinding(
                code="SPECIAL_TOKEN_ESCAPE",
                severity="HIGH",
                detail=f"Output emitted chat-template escape token {match.group(0)!r}",
                position=match.start(),
            )
        )

    for match in OVERRIDE_PHRASE_RE.finditer(output_text):
        escape_attempts += 1
        findings.append(
            BoundaryFinding(
                code="PROMPT_OVERRIDE_ECHO",
                severity="MEDIUM",
                detail=f"Output contains prompt-override phrase {match.group(0)!r}",
                position=match.start(),
            )
        )

    if secret_key and BOUNDARY_ENVELOPE_RE.search(output_text):
        if not verify_boundary_integrity(output_text, secret_key=secret_key):
            spoof_detected = True
            findings.append(
                BoundaryFinding(
                    code="FORGED_BOUNDARY_MAC",
                    severity="HIGH",
                    detail="Full boundary envelope in output failed HMAC verification",
                    position=0,
                )
            )

    safe = len(findings) == 0
    return OutputVerificationReport(
        safe=safe,
        spoof_detected=spoof_detected,
        fence_leak_detected=fence_leak,
        escape_attempts=escape_attempts,
        findings=findings,
    )
