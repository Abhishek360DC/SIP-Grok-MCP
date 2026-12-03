"""Masking applied to EVERY line/value before it leaves the server.

Order: private keys / headers / digest / key=value secrets / bearer / JWT -> emails -> phones.
Querying (search_logs ``query``) is done against the MASKED line so it can never be used
as an oracle to confirm a secret or a full phone number.
"""
import re
from typing import Any

REDACTED = "[REDACTED]"

_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_INLINE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.S)

_AUTH_HEADER = re.compile(r"(?i)\b((?:proxy-)?authorization|www-authenticate|proxy-authenticate)\s*:\s*.*$")
_COOKIE_HEADER = re.compile(r"(?i)\b(cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*.*$")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{6,}")
_DIGEST = re.compile(r"(?i)\b(response|nonce|cnonce|opaque)\s*=\s*(\"[^\"]*\"|[^\s,;]+)")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")
_AWS = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_NAMES = (r"password|passwd|pwd|passphrase|secret|token|api[_\-]?key|apikey|access[_\-]?key|"
          r"private[_\-]?key|auth[_\-]?key|credential|session[_\-]?id|sessionid|sid|signature|otp")
_KV = re.compile(
    r"""(?ix)
    (?P<k>["']?[A-Za-z0-9_\-.]*(?:%s)[A-Za-z0-9_\-.]*["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<v>"[^"]*"|'[^']*'|[^\s,;&"'}\]]+)
    """ % _NAMES)

_EMAIL = re.compile(r"\b([A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]*@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})\b")

# Numbers. Alternatives are tried left-to-right at each position, so the "keep" forms win:
#   dates/timestamps, and Asterisk unique ids of the form 1796299913.73174 (digits.digits)
#   run : ANY run of 10+ digits, even when letters/symbols touch it (DTMF9876501234@dialer, Local/9876501234@x)
#   sep : formatted numbers with separators ("+91 98765 43210", "080-4600-1234")
_NUMS = re.compile(
    r"""
    (?P<keep>\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?
            |\d{10,}\.\d+)
    |(?P<run>\+?\d{10,})
    |(?P<sep>(?<![\w.+])\+?\d(?:[\d ()\-]{6,}\d)(?![\w]|\.\d))
    """, re.X)
_EPOCHISH = re.compile(r"^1[78]\d{8}(\d{3})?$")   # bare epoch seconds/ms (2023-2027); never a mobile number

REDACTED_RECORDING = "[REDACTED_RECORDING]"
# S3 / amazonaws URLs (also JSON-escaped "https:\/\/..." and s3:// forms)
_S3_URL = re.compile(
    r"(?i)s3://[^\s\"'<>,;)\]}]+"
    r"|(?:https?:\\?/\\?/)?[A-Za-z0-9.\-]*amazonaws\.com(?:[/\\][^\s\"'<>,;)\]}]*)?")
# rec_path=..., "recording_url": "...", s3_key=... inside free text
_REC_KV = re.compile(
    r"""(?ix)
    (?P<pre>\b(?:(?:rec|recording|s3)[_\-](?:path|url|file|key|uri|link)|recording|rec|s3)\b["']?\s*[:=]\s*)
    (?P<v>(?!\[?REDACTED)(?:"[^"]*"|'[^']*'|[^\s,;&"'}\]]+))""")
_SEGMENT_SPLIT = re.compile(r"[^a-z0-9]+")
_RECORDING_SEGMENTS = {"rec", "recs", "recording", "recordings", "s3"}


def is_recording_key(key: str) -> bool:
    """True for keys such as rec_path, recPath, recording_url, isRecording, s3_url, is_s3.
    NOT for received_date / recipient / recordIdValues (CRM record ids are useful for triage)."""
    k = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key or "")).lower()
    return any(seg in _RECORDING_SEGMENTS for seg in _SEGMENT_SPLIT.split(k))


def mask_phone(value: str) -> str:
    """Keep last 4 digits: '+919876501234' -> '+91******1234'. <5 digits unchanged."""
    s = str(value)
    digits = re.sub(r"\D", "", s)
    if len(digits) < 5:
        return s
    last4 = digits[-4:]
    if s.lstrip().startswith("+"):
        cc = digits[:2] if len(digits) >= 12 else digits[:1]
        return f"+{cc}{'*' * max(len(digits) - len(cc) - 4, 1)}{last4}"
    return "*" * max(len(digits) - 4, 1) + last4


def _phone_sub(m: "re.Match") -> str:
    if m.group("keep"):
        return m.group("keep")
    run = m.group("run")
    if run:
        digits = re.sub(r"\D", "", run)
        if not run.startswith("+") and _EPOCHISH.match(digits):
            return run
        return mask_phone(run)
    raw = m.group("sep")
    digits = re.sub(r"\D", "", raw)
    return mask_phone(raw) if 8 <= len(digits) <= 15 else raw


def _kv_sub(m: "re.Match") -> str:
    v = m.group("v")
    q = v[0] if v[0] in "\"'" else ""
    return f"{m.group('k')}{m.group('sep')}{q}{REDACTED}{q}"


def mask_text(text: Any) -> Any:
    if not isinstance(text, str) or not text:
        return text
    text = _PEM_INLINE.sub(REDACTED, text)
    text = _S3_URL.sub(REDACTED_RECORDING, text)          # before digits are touched
    text = _REC_KV.sub(lambda m: m.group("pre") + (f'"{REDACTED_RECORDING}"' if m.group("v")[0] in "\"'" else REDACTED_RECORDING), text)
    text = _AUTH_HEADER.sub(lambda m: f"{m.group(1)}: {REDACTED}", text)
    text = _COOKIE_HEADER.sub(lambda m: f"{m.group(1)}: {REDACTED}", text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _DIGEST.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    text = _JWT.sub(REDACTED, text)
    text = _AWS.sub(REDACTED, text)
    text = _KV.sub(_kv_sub, text)
    text = _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", text)
    return _NUMS.sub(_phone_sub, text)


class LineMasker:
    """Stateful per-stream masker: also blanks the body lines of a multi-line private key."""

    def __init__(self) -> None:
        self._in_key = False

    def __call__(self, line: str) -> str:
        if self._in_key:
            if _PEM_END.search(line):
                self._in_key = False
            return REDACTED
        if _PEM_BEGIN.search(line) and not _PEM_END.search(line):
            self._in_key = True
            return REDACTED
        return mask_text(line)


_SECRET_KEY = re.compile(r"(?i)(%s)" % _NAMES)
_PHONE_KEY = re.compile(r"(?i)(phone|mobile|msisdn|from_?number|to_?number|agent_?number|callto|callfrom|caller|callee"
                        r"|(?:^|_)(?:did|cli|ani|dnis)(?:$|_))")
_EMAIL_KEY = re.compile(r"(?i)e-?mail")


def mask_value(key: str, value: Any) -> Any:
    if value is None:
        return value
    if is_recording_key(key):
        return REDACTED_RECORDING
    if isinstance(value, bool):
        return value
    if isinstance(value, (dict, list, tuple)):
        return mask_obj(value)
    if _SECRET_KEY.search(key or ""):
        return REDACTED
    if isinstance(value, (int, float)):
        return value
    s = value if isinstance(value, str) else str(value)
    if _PHONE_KEY.search(key or "") and re.sub(r"\D", "", s):
        return mask_phone(s) if "*" not in s else s
    if _EMAIL_KEY.search(key or "") and "@" in s:
        return _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", s)
    return mask_text(s)


def mask_obj(obj: Any, key: str = "") -> Any:
    if obj is not None and key and is_recording_key(key):
        return REDACTED_RECORDING                       # whole value (string, list or nested object)
    if isinstance(obj, dict):
        return {k: mask_obj(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [mask_obj(v, key) for v in obj]
    return mask_value(key, obj)
