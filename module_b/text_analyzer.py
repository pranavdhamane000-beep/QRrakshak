"""Offline message-text phishing scoring for QRakshak Module B.

Scores email subjects, bodies, sender identity, and authentication headers
without any network calls, external LLM APIs, or changes to URL ML artifacts.

Strict constraints:
- 100% offline: uses only stdlib regex/email/html parsing + offline tldextract.
- Latency: < 5 ms per message (precompiled regexes + cached brand registry).
- Anti-false-positive guardrail: single generic category (without brand-sender
  mismatch or auth failure) is capped at <= 25 (LOW).
"""

from __future__ import annotations

import html
import re
from email.utils import parseaddr
from pathlib import Path
from typing import Any

try:
    from module_b.rule_engine import (
        BrandEntry,
        _is_official_domain,
        _tokenize,
        extract_domain_parts,
        load_brand_list,
    )
except ImportError:
    from rule_engine import (
        BrandEntry,
        _is_official_domain,
        _tokenize,
        extract_domain_parts,
        load_brand_list,
    )

MODULE_DIR = Path(__file__).resolve().parent
DEFAULT_BRAND_LIST_PATH = MODULE_DIR / "brand_list.json"

MEDIUM_THRESHOLD = 0.35
HIGH_THRESHOLD = 0.70

SINGLE_CATEGORY_CAP = 25
TWO_CATEGORY_FLOOR = 35
HIGH_RISK_FLOOR = 70

_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")

_AUTH_FAIL_RE = re.compile(r"\b(spf|dmarc)\s*=\s*fail\b", re.IGNORECASE)

# Category 1: Urgency / Coercion
_URGENCY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("urgent", r"\burgent(?:ly)?\b"),
        ("immediately", r"\bimmediately\b|\bimmediate action\b"),
        (
            "short time window",
            r"\bwithin\s+\d+\s*(?:min|mins|minute|minutes|hr|hrs|hour|hours)\b",
        ),
        ("on hold", r"\bon hold\b"),
        ("suspended", r"\bsuspended\b|\bsuspension\b"),
        ("blocked", r"\bblocked\b"),
        ("final warning", r"\bfinal warning\b|\bfinal notice\b"),
        ("action required", r"\baction required\b"),
        ("avoid suspension", r"\bavoid suspension\b"),
        ("expire", r"\bexpir(?:e|es|ed|ing)\b"),
        ("deactivated", r"\bdeactivat(?:e|ed|ion)\b"),
        ("account locked", r"\b(?:account|access)\s+(?:is\s+)?locked\b"),
        ("last chance", r"\blast chance\b"),
        ("respond now", r"\brespond now\b|\bright away\b"),
        ("overdue", r"\boverdue\b"),
    )
)

# Category 2: Credential / Financial / India-Aware Lures
_CREDENTIAL_LURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("kyc", r"\bkyc\b"),
        ("otp", r"\botp\b|\bone[- ]time password\b"),
        ("upi pin", r"\bupi\s+pin\b"),
        ("enter pin", r"\benter\s+(?:your\s+)?pin\b"),
        ("mpin", r"\bmpin\b"),
        ("cvv", r"\bcvv\b"),
        ("refund", r"\brefund(?:s|able)?\b"),
        ("cashback", r"\bcashback\b"),
        ("verify your account", r"\bverify\s+(?:your\s+)?account\b"),
        ("verify credentials", r"\bverify\s+(?:your\s+)?credentials\b"),
        ("verify identity", r"\bverify\s+(?:your\s+)?identity\b"),
        ("confirm your account", r"\bconfirm\s+(?:your\s+)?account\b"),
        ("update account/bank", r"\bupdate\s+(?:your\s+)?(?:account|bank|kyc|pan|details)\b"),
        ("password", r"\bpassword\b|\bpasscode\b"),
        ("pan", r"\bpan(?:\s+card)?\b"),
        ("aadhaar", r"\baadhaar\b|\baadhar\b"),
        ("payroll", r"\bpayroll\b|\bsalary\s+(?:hold|suspended|blocked)\b"),
        ("tax declaration", r"\btax\s+declaration\b|\bincome\s+tax\s+refund\b"),
        ("bank details", r"\bbank\s+details\b|\baccount\s+details\b"),
        ("login credentials", r"\blogin\s+credentials\b"),
        ("claim reward/prize", r"\bclaim\s+(?:your\s+)?(?:prize|reward|refund|cashback)\b"),
        ("netbanking", r"\bnetbanking\b"),
    )
)

# Category 3: QR / Attachment Channel-Switch Lures
_QR_ATTACHMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("scan the attached qr", r"\bscan\s+(?:the\s+|this\s+)?attached\s+qr\b"),
        ("scan qr", r"\bscan\s+(?:the\s+|this\s+)?qr(?:\s+code)?\b"),
        ("scan this code", r"\bscan\s+(?:this|the)\s+code\b"),
        (
            "scan to act",
            r"\bscan\s+to\s+(?:receive|claim|verify|pay|login|unlock|update|confirm|continue|access|view|reset)\b",
        ),
        ("mobile device to complete", r"\bmobile\s+device\s+to\s+complete\b"),
        ("use phone to scan/verify", r"\buse\s+(?:your\s+)?phone\s+to\s+(?:scan|complete|verify)\b"),
        ("open attached html", r"\bopen\s+(?:the\s+)?attached\s+html\b|\bhtml\s+attachment\b"),
        ("download and open", r"\bdownload\s+and\s+open\b"),
        ("enable macros", r"\benable\s+macros\b"),
    )
)

_BRAND_CACHE: dict[Path, list[BrandEntry]] = {}


def _get_brands(brand_list_path: str | Path | None = None) -> list[BrandEntry]:
    target = (
        Path(brand_list_path).resolve()
        if brand_list_path is not None
        else DEFAULT_BRAND_LIST_PATH.resolve()
    )
    cached = _BRAND_CACHE.get(target)
    if cached is not None:
        return cached
    brands, _ = load_brand_list(target)
    _BRAND_CACHE[target] = brands
    return brands


def _normalize_user_id(user_id: str | None) -> str | None:
    if user_id is None:
        return None
    if not isinstance(user_id, str):
        return str(user_id).strip().lower() or None
    normalized = user_id.strip().lower()
    return normalized if normalized else None


def _clean_text(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    if not raw:
        return ""
    text = raw
    if "<" in text and ">" in text:
        text = _SCRIPT_STYLE_RE.sub(" ", text)
        text = _HTML_TAG_RE.sub(" ", text)
        text = html.unescape(text)
    return _WHITESPACE_RE.sub(" ", text).strip()


def _score_to_risk_level(final_score: float) -> str:
    if final_score >= HIGH_THRESHOLD:
        return "HIGH"
    if final_score >= MEDIUM_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def _match_patterns(
    text: str,
    patterns: tuple[tuple[str, re.Pattern[str]], ...],
) -> list[str]:
    hits: list[str] = []
    for label, regex in patterns:
        if regex.search(text):
            hits.append(label)
    return hits


def _extract_sender_parts(sender: str | None) -> tuple[str, str, str]:
    """Return (display_name, hostname, registered_domain) strictly offline."""
    if not sender or not isinstance(sender, str):
        return ("", "", "")
    display_name, addr = parseaddr(sender.strip())
    addr = addr.strip().lower()
    if "@" in addr:
        host = addr.rsplit("@", 1)[1].strip(" <>.,;").rstrip(".")
    else:
        raw_clean = sender.strip().lower().strip(" <>.,;").rstrip(".")
        host = raw_clean if "." in raw_clean and " " not in raw_clean else ""
    if not host:
        return (_clean_text(display_name), "", "")
    _, _, _, reg = extract_domain_parts(host)
    return (_clean_text(display_name), host, reg)


def _check_sender_brand_mismatch(
    combined_text: str,
    sender_display_name: str,
    sender_host: str,
    sender_reg: str,
    brands: list[BrandEntry],
) -> list[str]:
    if not sender_host:
        return []
    tokens = set(_tokenize(f"{sender_display_name} {combined_text}"))
    if not tokens:
        return []

    mismatches: list[str] = []
    for brand in brands:
        matched_alias = None
        for alias in brand.aliases:
            if alias in tokens:
                matched_alias = alias
                break
        if matched_alias is None:
            continue
        official_set = {d.lower().rstrip(".") for d in brand.official_domains}
        if not _is_official_domain(sender_host, sender_reg, official_set):
            mismatches.append(
                f"sender-brand mismatch: references {brand.name} ('{matched_alias}') "
                f"from non-official sender domain '{sender_reg or sender_host}'"
            )
    return mismatches


def analyze_message_text(
    subject: str = "",
    body: str = "",
    sender: str | None = None,
    auth_results: str | None = None,
    email_id: str | None = None,
    user_id: str | None = None,
    *,
    brand_list_path: str | Path | None = None,
) -> dict[str, Any]:
    """Score email subject/body text offline for phishing & social-engineering cues.

    Returns:
        Dict with ``email_id``, ``user_id``, ``text_score`` (0-100),
        ``final_score`` (0.0-1.0), ``risk_level`` (LOW/MEDIUM/HIGH),
        ``triggered_categories``, and ``reasons``.
    """
    normalized_user = _normalize_user_id(user_id)
    clean_subject = _clean_text(subject)
    clean_body = _clean_text(body)

    if not clean_subject and not clean_body:
        return {
            "email_id": email_id,
            "user_id": normalized_user,
            "text_score": 0,
            "final_score": 0.0,
            "risk_level": "LOW",
            "triggered_categories": [],
            "reasons": ["empty_message_text"],
        }

    combined = f"{clean_subject} {clean_body}".strip()
    triggered_categories: list[str] = []
    reasons: list[str] = []
    raw_score = 0

    # Category 1: Urgency / Coercion
    urgency_hits = _match_patterns(combined, _URGENCY_PATTERNS)
    if urgency_hits:
        triggered_categories.append("urgency_coercion")
        raw_score += min(35, 20 + (len(urgency_hits) - 1) * 8)
        reasons.append(f"urgency/coercion cue(s): {', '.join(urgency_hits[:4])}")

    # Category 2: Credential / Financial / India-Aware Lures
    cred_hits = _match_patterns(combined, _CREDENTIAL_LURE_PATTERNS)
    if cred_hits:
        triggered_categories.append("credential_financial_lure")
        raw_score += min(45, 25 + (len(cred_hits) - 1) * 10)
        reasons.append(f"credential/financial lure(s): {', '.join(cred_hits[:4])}")

    # Category 3: QR / Attachment Channel-Switch Lures
    qr_hits = _match_patterns(combined, _QR_ATTACHMENT_PATTERNS)
    if qr_hits:
        triggered_categories.append("qr_attachment_lure")
        raw_score += min(35, 22 + (len(qr_hits) - 1) * 8)
        reasons.append(f"QR/attachment lure(s): {', '.join(qr_hits[:4])}")

    # Category 4: Sender / Brand / Auth Signals
    has_brand_mismatch = False
    has_auth_failure = False
    sender_display_name, sender_host, sender_reg = _extract_sender_parts(sender)
    if sender_host:
        brands = _get_brands(brand_list_path)
        mismatches = _check_sender_brand_mismatch(
            combined_text=combined,
            sender_display_name=sender_display_name,
            sender_host=sender_host,
            sender_reg=sender_reg,
            brands=brands,
        )
        if mismatches:
            has_brand_mismatch = True
            raw_score += 40
            reasons.extend(mismatches[:2])

    if isinstance(auth_results, str) and auth_results.strip():
        auth_fails = sorted(
            {f"{m.group(1).lower()}=fail" for m in _AUTH_FAIL_RE.finditer(auth_results)}
        )
        if auth_fails:
            has_auth_failure = True
            raw_score += min(45, 25 * len(auth_fails))
            reasons.append(f"email authentication failure(s): {', '.join(auth_fails)}")

    if has_brand_mismatch or has_auth_failure:
        triggered_categories.append("sender_brand_auth")

    cat_count = len(triggered_categories)
    has_strong_sender_signal = has_brand_mismatch or has_auth_failure

    # Anti-false-positive guardrail & multi-category escalation
    if cat_count == 0:
        text_score = 0
        reasons.append("no suspicious message-text phishing cues detected")
    elif cat_count == 1 and not has_strong_sender_signal:
        text_score = min(raw_score, SINGLE_CATEGORY_CAP)
        reasons.append(
            "anti-false-positive guardrail: single generic category capped at LOW (<= 25)"
        )
    else:
        text_score = raw_score
        if cat_count >= 2 and text_score < TWO_CATEGORY_FLOOR:
            text_score = TWO_CATEGORY_FLOOR
        has_urgency = "urgency_coercion" in triggered_categories
        has_cred = "credential_financial_lure" in triggered_categories
        has_third_cue = (
            "qr_attachment_lure" in triggered_categories or has_strong_sender_signal
        )
        if (cat_count >= 3 or (has_urgency and has_cred and has_third_cue)) and text_score < HIGH_RISK_FLOOR:
            text_score = HIGH_RISK_FLOOR

    text_score = int(max(0, min(100, round(text_score))))
    final_score = round(text_score / 100.0, 4)
    risk_level = _score_to_risk_level(final_score)

    return {
        "email_id": email_id,
        "user_id": normalized_user,
        "text_score": text_score,
        "final_score": final_score,
        "risk_level": risk_level,
        "triggered_categories": triggered_categories,
        "reasons": reasons,
    }
