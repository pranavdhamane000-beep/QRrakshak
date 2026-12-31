"""Offline rule engine for QRakshak Module B (URL Phishing Intelligence).

Strict offline guarantees:
- Zero outbound network requests, DNS lookups, or live URL expansion.
- ``tldextract`` is configured with ``suffix_list_urls=()`` and ``cache_dir=None``
  so only the bundled public suffix list snapshot is ever consulted.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

MODULE_DIR = Path(__file__).resolve().parent
DEFAULT_BRAND_LIST_PATH = MODULE_DIR / "brand_list.json"
DEFAULT_SHORTLINK_MAP_PATH = MODULE_DIR / "shortlink_map.json"
DEFAULT_TRUSTED_DOMAINS_PATH = MODULE_DIR / "trusted_domains.json"

# Strictly offline TLD extractor: never downloads PSL updates, never writes cache.
OFFLINE_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
)

SUSPICIOUS_TLDS = frozenset(
    {
        "xyz",
        "top",
        "click",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "loan",
        "work",
        "support",
        "rest",
        "buzz",
        "info",
        "surf",
        "shop",
        "cc",
        "pw",
        "monster",
        "quest",
        "sbs",
        "cfd",
        "icu",
        "gq",
        "vip",
        "fit",
        "cam",
        "cyou",
        "live",
        "site",
        "online",
        "store",
        "one",
    }
)

CREDENTIAL_KEYWORDS = frozenset(
    {
        "login",
        "logon",
        "signin",
        "signup",
        "verify",
        "verification",
        "kyc",
        "update",
        "upgrade",
        "secure",
        "security",
        "password",
        "passwd",
        "pwd",
        "otp",
        "mpin",
        "pin",
        "refund",
        "claim",
        "suspended",
        "suspend",
        "unlock",
        "reset",
        "credential",
        "credentials",
        "auth",
        "authenticate",
        "wallet",
        "pan",
        "aadhaar",
        "aadhar",
        "reward",
        "cashback",
        "reactivate",
        "confirm",
    }
)

# Common brand-abuse companion words in domain labels / paths
PHISHING_CONTEXT_TOKENS = CREDENTIAL_KEYWORDS | frozenset(
    {
        "bank",
        "banking",
        "netbanking",
        "portal",
        "account",
        "online",
        "support",
        "helpdesk",
        "alert",
        "service",
        "gov",
        "india",
        "tax",
        "upi",
        "ticket",
        "payment",
        "pay",
        "customer",
        "care",
    }
)

CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")

# Query parameter names commonly abused for open redirects
REDIRECT_PARAM_NAMES = frozenset(
    {
        "redirect",
        "redirect_uri",
        "redirect_url",
        "next",
        "url",
        "goto",
        "dest",
        "destination",
        "return",
        "return_to",
        "return_url",
        "continue",
        "target",
        "callback",
    }
)

# Generic words / multi-part suffix fragments that must never become brand primary_labels
GENERIC_PRIMARY_LABELS = frozenset(
    {
        "bank",
        "gov",
        "nic",
        "org",
        "co",
        "com",
        "net",
        "edu",
        "in",
        "india",
        "online",
        "www",
        "portal",
        "services",
    }
)

# Multi-label public suffixes introduced after bundled PSL snapshots (e.g., RBI .bank.in)
EXTRA_PUBLIC_SUFFIXES = ("bank.in", "fin.in", "gov.in", "nic.in", "co.in", "org.in")

# Non-government hostname lure tokens (flagged only on non-.gov/.gov.in/.nic.in domains)
GOV_LURE_EXACT_TOKENS = frozenset({"modgov", "govt", "ingov", "govindia", "incometax"})
GOV_LURE_COMPOUND_FRAGMENTS = ("modgov", "govindia")

# High-abuse free-hosting parent domains (flagged only when paired with a suspicious subdomain)
FREE_HOST_DOMAINS = frozenset(
    {
        "myartsonline.com",
        "000webhostapp.com",
        "weebly.com",
        "blogspot.com",
    }
)
FREE_HOST_SUSPICIOUS_SUBDOMAIN_TOKENS = CREDENTIAL_KEYWORDS | frozenset(
    {
        "gov",
        "govt",
        "ingov",
        "modgov",
        "incometax",
        "tax",
        "official",
        "portal",
        "helpdesk",
        "support",
        "alert",
        "admin",
        "account",
        "bank",
        "upi",
    }
)

# Homoglyph substitution maps (two variants for '1': 'i' and 'l')
_HOMOGLYPH_BASE = str.maketrans(
    {
        "0": "o",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)


@dataclass
class BrandEntry:
    name: str
    key: str
    aliases: list[str]
    official_domains: list[str]
    primary_labels: set[str]
    category: str


@dataclass
class RuleResult:
    rule_score: int
    reasons: list[str] = field(default_factory=list)
    manual_review: bool = False
    is_shortlink: bool = False
    shortlink_status: str | None = None
    resolved_url: str | None = None
    analyzed_url: str = ""
    signals: dict[str, Any] = field(default_factory=dict)


def _normalize_homoglyphs(text: str) -> set[str]:
    """Return plausible ASCII-skeleton normalizations for lookalike matching."""
    base = text.lower().translate(_HOMOGLYPH_BASE)
    base = base.replace("rn", "m").replace("vv", "w")
    variants = {
        base.replace("1", "i"),
        base.replace("1", "l"),
    }
    return variants


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if abs(len(a) - len(b)) > 3:
        return abs(len(a) - len(b))
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _collapse_repeats(text: str) -> str:
    """Collapse consecutive duplicate letters (e.g., 'hdffcbank' -> 'hdfcbank')."""
    if not text:
        return text
    out = [text[0]]
    for ch in text[1:]:
        if ch != out[-1]:
            out.append(ch)
    return "".join(out)


def _tokenize(text: str) -> list[str]:
    return [tok for tok in TOKEN_SPLIT_RE.split(text.lower()) if tok]


def extract_domain_parts(hostname: str) -> tuple[str, str, str, str]:
    """Extract (subdomain, domain, suffix, registered_domain) strictly offline.

    Handles reserved/custom suffixes like ``.example`` gracefully.
    """
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return ("", "", "", "")
    ext = OFFLINE_TLD_EXTRACTOR(host)
    subdomain = ext.subdomain
    domain = ext.domain
    suffix = ext.suffix
    registered = ext.top_domain_under_public_suffix
    if not registered:
        # Fallback for reserved TLDs not in PSL (e.g., .example, localhost)
        parts = host.split(".")
        if len(parts) >= 2:
            registered = ".".join(parts[-2:])
            domain = parts[-2]
            suffix = parts[-1]
            subdomain = ".".join(parts[:-2])
        else:
            registered = host
            domain = host
            suffix = ""
            subdomain = ""
    else:
        # Handle newer multi-label suffixes absent from older bundled PSL snapshots (e.g., RBI .bank.in)
        for extra in EXTRA_PUBLIC_SUFFIXES:
            if host.endswith("." + extra) and suffix != extra:
                prefix = host[: -(len(extra) + 1)]
                prefix_parts = [p for p in prefix.split(".") if p]
                if prefix_parts:
                    domain = prefix_parts[-1]
                    subdomain = ".".join(prefix_parts[:-1])
                    suffix = extra
                    registered = f"{domain}.{extra}"
                break
    return (subdomain, domain, suffix, registered)


def detect_ip_host(hostname: str) -> tuple[bool, int | None, str | None]:
    """Detect whether hostname is an IPv4 or IPv6 literal using stdlib ipaddress."""
    if not hostname:
        return (False, None, None)
    clean = hostname.strip().strip("[]")
    # Strip IPv6 zone identifier (e.g., fe80::1%eth0) if present.
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
        return (True, addr.version, str(addr))
    except ValueError:
        return (False, None, None)


def parse_and_validate_url(raw_url: Any) -> tuple[bool, str | None, Any | None, str | None]:
    """Validate and parse a URL string strictly offline.

    Returns: (is_valid, cleaned_url, SplitResult | None, error_reason | None)
    """
    if not isinstance(raw_url, str):
        return (False, None, None, "URL must be a string")
    cleaned = raw_url.strip()
    if not cleaned:
        return (False, None, None, "URL is empty")
    if CONTROL_CHARS_RE.search(cleaned):
        return (False, None, None, "URL contains control characters")
    if any(ch.isspace() for ch in cleaned):
        return (False, None, None, "URL contains whitespace")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        return (False, None, None, f"failed to parse URL: {exc}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        if not scheme:
            return (False, None, None, "URL missing http/https scheme")
        return (False, None, None, f"unsupported URL scheme '{scheme}'")

    if not parsed.netloc:
        return (False, None, None, "URL missing host")

    # Reject malformed ports (ValueError on invalid or out-of-range ports)
    try:
        _ = parsed.port
    except ValueError as exc:
        return (False, None, None, f"invalid port: {exc}")

    hostname = parsed.hostname
    if not hostname:
        return (False, None, None, "URL missing valid hostname")

    # Basic host sanity: avoid bare punctuation / empty labels in domain names
    is_ip, _, _ = detect_ip_host(hostname)
    if not is_ip:
        if ".." in hostname or hostname.startswith("."):
            return (False, None, None, "hostname contains malformed dot sequence")
        if len(hostname) > 253:
            return (False, None, None, "hostname exceeds 253 characters")
        labels = hostname.rstrip(".").split(".")
        if len(labels) < 2 and hostname.lower() != "localhost":
            return (False, None, None, "hostname missing top-level domain")
        if any(not lbl or len(lbl) > 63 for lbl in labels):
            return (False, None, None, "hostname contains invalid label length")

    return (True, cleaned, parsed, None)


def load_brand_list(path: str | Path | None = None) -> tuple[list[BrandEntry], set[str]]:
    """Load curated official Indian brand domains from JSON."""
    target = Path(path) if path is not None else DEFAULT_BRAND_LIST_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)

    brands: list[BrandEntry] = []
    official_domains: set[str] = set()
    for item in data.get("brands", []):
        domains = [d.strip().lower().rstrip(".") for d in item.get("official_domains", []) if d]
        official_domains.update(domains)
        primary_labels: set[str] = set()
        for dom in domains:
            _, label, _, _ = extract_domain_parts(dom)
            low_label = label.lower()
            if low_label and len(low_label) >= 4 and low_label not in GENERIC_PRIMARY_LABELS:
                primary_labels.add(low_label)
        aliases = [a.strip().lower() for a in item.get("aliases", []) if a]
        brands.append(
            BrandEntry(
                name=item["name"],
                key=item["key"],
                aliases=aliases,
                official_domains=domains,
                primary_labels=primary_labels,
                category=item.get("category", "general"),
            )
        )
    return brands, official_domains


def load_shortlink_map(path: str | Path | None = None) -> tuple[set[str], dict[str, str]]:
    """Load offline short-link domain list and demo mappings from JSON."""
    target = Path(path) if path is not None else DEFAULT_SHORTLINK_MAP_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)

    shortener_domains = {
        d.strip().lower().rstrip(".") for d in data.get("shortener_domains", []) if d
    }
    raw_mappings = data.get("mappings", {})
    normalized_mappings: dict[str, str] = {}
    for k, v in raw_mappings.items():
        key = k.strip()
        val = v.strip()
        normalized_mappings[key.lower()] = val
        normalized_mappings[key.lower().rstrip("/")] = val
        # Also store scheme-agnostic hostname+path key for resilient offline lookup
        parsed = urlsplit(key)
        if parsed.hostname:
            host_path = f"{parsed.hostname.lower()}{parsed.path}".rstrip("/")
            if parsed.query:
                host_path = f"{host_path}?{parsed.query}"
            normalized_mappings.setdefault(host_path, val)
    return shortener_domains, normalized_mappings


def load_trusted_domains(path: str | Path | None = None) -> set[str]:
    """Load curated offline global trusted registered domains from JSON."""
    target = Path(path) if path is not None else DEFAULT_TRUSTED_DOMAINS_PATH
    if not target.exists():
        return set()
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {
        d.strip().lower().rstrip(".")
        for d in data.get("trusted_domains", [])
        if isinstance(d, str) and d.strip()
    }


def _detect_open_redirect(query: str, registered_domain: str) -> tuple[bool, str | None]:
    """Detect suspicious external open-redirect targets in URL query parameters.

    Relative paths/tokens (e.g., ``redirect=dashboard_summary_view``) are ignored.
    Only absolute external URLs (different registered domain), protocol-relative
    external URLs (``//evil.example``), or dangerous schemes (``javascript:``,
    ``data:``) trigger this signal.
    """
    if not query:
        return (False, None)
    host_reg = registered_domain.lower().rstrip(".")
    for key, raw_val in parse_qsl(query, keep_blank_values=False):
        if key.strip().lower() not in REDIRECT_PARAM_NAMES:
            continue
        val = unquote(raw_val).strip()
        if not val:
            continue
        low_val = val.lower()
        if low_val.startswith(("javascript:", "data:", "vbscript:")):
            return (True, f"open-redirect parameter '{key}' uses dangerous scheme")
        candidate = f"https:{val}" if val.startswith("//") else val
        if low_val.startswith(("http://", "https://", "//")):
            try:
                parsed_target = urlsplit(candidate)
            except ValueError:
                continue
            target_host = (parsed_target.hostname or "").lower().rstrip(".")
            if not target_host:
                continue
            is_ip_target, _, _ = detect_ip_host(target_host)
            if is_ip_target:
                return (
                    True,
                    f"open-redirect parameter '{key}' targets raw IP '{target_host}'",
                )
            _, _, _, target_reg = extract_domain_parts(target_host)
            if target_reg and target_reg != host_reg:
                return (
                    True,
                    f"open-redirect parameter '{key}' targets external domain '{target_reg}'",
                )
    return (False, None)


def _lookup_shortlink(url: str, parsed: Any, mappings: dict[str, str]) -> str | None:
    lower = url.strip().lower()
    if lower in mappings:
        return mappings[lower]
    no_slash = lower.rstrip("/")
    if no_slash in mappings:
        return mappings[no_slash]
    host_path = f"{parsed.hostname.lower()}{parsed.path}".rstrip("/")
    if parsed.query:
        host_path = f"{host_path}?{parsed.query}"
    return mappings.get(host_path)


def _is_official_domain(hostname: str, registered_domain: str, official_domains: set[str]) -> bool:
    host = hostname.lower().rstrip(".")
    reg = registered_domain.lower().rstrip(".")
    if reg in official_domains or host in official_domains:
        return True
    for off in official_domains:
        if host == off or host.endswith("." + off):
            return True
    return False


def _detect_brand_impersonation(
    hostname: str,
    subdomain: str,
    domain_label: str,
    registered_domain: str,
    path_query: str,
    brands: list[BrandEntry],
    official_domains: set[str],
    has_credential_context: bool,
    has_risky_path_context: bool = False,
) -> tuple[bool, bool, int, list[str], str | None]:
    """Check verified official domain status and Indian brand impersonation.

    Returns: (is_official, is_impersonation, score_delta, reasons, matched_brand_name)
    """
    if _is_official_domain(hostname, registered_domain, official_domains):
        return (True, False, 0, [], None)

    domain_tokens = _tokenize(domain_label)
    subdomain_tokens = _tokenize(subdomain)
    path_tokens = _tokenize(path_query)

    all_domain_label_compact = re.sub(r"[^a-z0-9]", "", domain_label.lower())
    domain_homoglyphs = _normalize_homoglyphs(domain_label.lower())
    label_tokens_homoglyphs = {
        variant for tok in domain_tokens for variant in _normalize_homoglyphs(tok)
    }

    reasons: list[str] = []
    score = 0
    matched_brand: str | None = None
    is_impersonation = False

    for brand in brands:
        # 1) Tokenized alias in registrable domain (avoids substring hits like 'taxis'->'axis')
        matched_alias = None
        for alias in brand.aliases:
            if alias in domain_tokens:
                matched_alias = alias
                break
            # Exact alias embedded in concatenated label only for longer distinctive aliases
            if len(alias) >= 5 and alias in all_domain_label_compact:
                if any(ctx in domain_tokens or ctx in path_tokens for ctx in PHISHING_CONTEXT_TOKENS):
                    matched_alias = alias
                    break

        if matched_alias:
            is_impersonation = True
            matched_brand = brand.name
            score = max(score, 55)
            reasons.append(
                f"Indian brand impersonation suspected: '{matched_alias}' ({brand.name}) in non-official domain '{registered_domain}'"
            )
            continue

        # 2) Homoglyph / lookalike exact match on domain label or token
        homoglyph_hit = False
        for target_label in brand.primary_labels:
            if target_label in domain_homoglyphs or target_label in label_tokens_homoglyphs:
                homoglyph_hit = True
                is_impersonation = True
                matched_brand = brand.name
                score = max(score, 55)
                reasons.append(
                    f"Indian brand lookalike/homoglyph detected: '{domain_label}' resembles {brand.name} ('{target_label}')"
                )
                break
            # Also test hyphenated token variants (e.g. 'ic1cibank-secure')
            for tok in domain_tokens:
                if len(tok) < 5:
                    continue
                for var in _normalize_homoglyphs(tok):
                    if var == target_label:
                        homoglyph_hit = True
                        break
                    # Only apply fuzzy edit-distance typosquatting to distinctive >=5-char brand labels
                    # to avoid false positives on short common words (e.g., 'taxis' vs 'axis').
                    if len(target_label) < 5:
                        continue
                    dist = _levenshtein(var, target_label)
                    max_dist = 1 if len(target_label) <= 7 else 2
                    if 0 < dist <= max_dist:
                        # Guard against common short unrelated words via minimum ratio
                        collapsed_var = _collapse_repeats(var)
                        collapsed_target = _collapse_repeats(target_label)
                        if (
                            collapsed_var == collapsed_target
                            or dist == 1
                            or (len(target_label) >= 8 and dist == 2)
                        ):
                            homoglyph_hit = True
                            break
                if homoglyph_hit:
                    break
            if homoglyph_hit:
                is_impersonation = True
                matched_brand = brand.name
                score = max(score, 50)
                reasons.append(
                    f"Indian brand typosquatting/lookalike detected: '{domain_label}' resembles {brand.name} ('{target_label}')"
                )
                break

        if homoglyph_hit:
            continue

        # 3) Brand alias abused in subdomain of non-official domain
        sub_alias = None
        for alias in brand.aliases:
            if alias in subdomain_tokens:
                sub_alias = alias
                break
            if len(alias) >= 5:
                for tok in subdomain_tokens:
                    if alias in _normalize_homoglyphs(tok):
                        sub_alias = alias
                        break
                if sub_alias:
                    break
        if sub_alias:
            is_impersonation = True
            matched_brand = brand.name
            score = max(score, 50)
            reasons.append(
                f"Indian brand abused in subdomain: '{sub_alias}' ({brand.name}) under non-official domain '{registered_domain}'"
            )
            continue

        # 4) Brand alias in path ONLY when corroborated by credential/phishing keywords
        # or risky structural signals (e.g., suspicious TLD, plain HTTP, '@')
        if has_credential_context or has_risky_path_context:
            for alias in brand.aliases:
                if len(alias) >= 3 and alias in path_tokens:
                    is_impersonation = True
                    matched_brand = brand.name
                    score = max(score, 30)
                    reasons.append(
                        f"Indian brand reference '{alias}' ({brand.name}) in path with risky context on non-official domain"
                    )
                    break

    return (False, is_impersonation, score, reasons, matched_brand)


class RuleEngine:
    """Reusable offline URL rule engine."""

    def __init__(
        self,
        brand_list_path: str | Path | None = None,
        shortlink_map_path: str | Path | None = None,
        trusted_domains_path: str | Path | None = None,
    ) -> None:
        self.brands, self.official_domains = load_brand_list(brand_list_path)
        self.shortener_domains, self.shortlink_map = load_shortlink_map(shortlink_map_path)
        self.trusted_domains = load_trusted_domains(trusted_domains_path)

    def evaluate(self, url: str) -> RuleResult:
        """Evaluate a validated URL against all offline security rules."""
        is_valid, cleaned, parsed, err = parse_and_validate_url(url)
        if not is_valid or cleaned is None or parsed is None:
            return RuleResult(
                rule_score=0,
                reasons=[f"invalid or malformed URL: {err}"],
                manual_review=True,
                analyzed_url=str(url) if url is not None else "",
                signals={"malformed": True, "error": err},
            )

        reasons: list[str] = []
        score = 0
        manual_review = False
        is_shortlink = False
        shortlink_status: str | None = None
        resolved_url: str | None = None
        target_url = cleaned
        target_parsed = parsed

        orig_host = parsed.hostname.lower().rstrip(".")
        _, _, _, orig_registered = extract_domain_parts(orig_host)

        # --- Rule 1: Offline Short-Link Handling ---
        if orig_registered in self.shortener_domains or orig_host in self.shortener_domains:
            is_shortlink = True
            mapped = _lookup_shortlink(cleaned, parsed, self.shortlink_map)
            if mapped:
                m_valid, m_cleaned, m_parsed, _ = parse_and_validate_url(mapped)
                if m_valid and m_cleaned is not None and m_parsed is not None:
                    shortlink_status = "resolved"
                    resolved_url = m_cleaned
                    target_url = m_cleaned
                    target_parsed = m_parsed
                    reasons.append(
                        f"short link resolved locally via offline map to '{m_parsed.hostname}'"
                    )
                else:
                    shortlink_status = "unknown"
                    manual_review = True
                    score += 50
                    reasons.append(
                        "manual review required: short link mapping target is malformed"
                    )
            else:
                shortlink_status = "unknown"
                manual_review = True
                score += 50
                reasons.append(
                    f"manual review required: unknown short link domain '{orig_registered}' not in offline map"
                )

        scheme = target_parsed.scheme.lower()
        hostname = target_parsed.hostname.lower().rstrip(".")
        port = target_parsed.port
        path_query = f"{target_parsed.path}?{target_parsed.query}" if target_parsed.query else target_parsed.path
        full_tokens = _tokenize(f"{target_parsed.netloc} {path_query}")
        path_query_tokens = _tokenize(path_query)

        # --- Rule 2: Robust IPv4 / IPv6 Host Detection ---
        is_ip, ip_version, normalized_ip = detect_ip_host(hostname)
        subdomain = ""
        domain_label = ""
        suffix = ""
        registered_domain = hostname
        if is_ip:
            score += 25
            reasons.append(f"raw IPv{ip_version} host detected ({normalized_ip})")
        else:
            subdomain, domain_label, suffix, registered_domain = extract_domain_parts(hostname)

        # --- Rule 3: Structural & Credential Signals ---
        unencrypted_http = scheme == "http"
        if unencrypted_http:
            score += 8
            reasons.append("unencrypted HTTP scheme")

        unusual_port = port is not None and port not in (80, 443)
        if unusual_port:
            score += 15
            reasons.append(f"unusual non-standard port ({port})")

        has_at_symbol = "@" in target_parsed.netloc
        if has_at_symbol:
            score += 35
            reasons.append("contains '@' userinfo obfuscation in authority")

        has_punycode = any(lbl.startswith("xn--") for lbl in hostname.split(".")) if not is_ip else False
        if has_punycode:
            score += 25
            reasons.append("punycode/IDN domain label ('xn--') detected")

        suspicious_tld = False
        if not is_ip and suffix:
            top_tld = suffix.split(".")[-1].lower()
            if top_tld in SUSPICIOUS_TLDS:
                suspicious_tld = True
                score += 22
                reasons.append(f"suspicious top-level domain '.{top_tld}'")

        has_open_redirect, redirect_reason = _detect_open_redirect(
            target_parsed.query, registered_domain
        )
        if has_open_redirect and redirect_reason:
            score += 25
            reasons.append(redirect_reason)

        subdomain_labels = [lbl for lbl in subdomain.split(".") if lbl] if subdomain else []
        # Ignore single 'www' when assessing excessive depth
        effective_subdomains = [lbl for lbl in subdomain_labels if lbl != "www"]
        excessive_subdomains = len(effective_subdomains) >= 3
        if len(effective_subdomains) >= 4:
            score += 28
            reasons.append(f"excessive subdomain depth ({len(effective_subdomains)} levels)")
        elif len(effective_subdomains) == 3:
            score += 18
            reasons.append(f"elevated subdomain depth ({len(effective_subdomains)} levels)")

        # Scope hyphen count strictly to hostname (subdomain + registered domain label),
        # never path/query strings (prevents false positives on UUIDs and slugs).
        host_for_hyphens = (
            f"{subdomain}.{domain_label}".strip(".") if not is_ip else ""
        )
        hyphen_count = host_for_hyphens.count("-") if host_for_hyphens else 0
        if hyphen_count >= 3:
            score += 18
            reasons.append(f"many hyphens in hostname ({hyphen_count})")
        elif hyphen_count == 2:
            score += 10
            reasons.append(f"multiple hyphens in hostname ({hyphen_count})")

        # Token-based credential keyword matching (host/subdomain vs path/query)
        host_tokens = _tokenize(f"{subdomain} {domain_label}") if not is_ip else []
        host_cred_keywords = sorted(set(host_tokens) & CREDENTIAL_KEYWORDS)
        path_cred_keywords = sorted(
            (set(path_query_tokens) & CREDENTIAL_KEYWORDS) - set(host_cred_keywords)
        )
        matched_cred_keywords = sorted(set(host_cred_keywords) | set(path_cred_keywords))
        has_credential_keywords = len(matched_cred_keywords) > 0

        # --- Rule 4: Brand Impersonation (High Priority) ---
        is_official = False
        brand_impersonation = False
        matched_brand: str | None = None
        if not is_ip and shortlink_status != "unknown":
            (
                is_official,
                brand_impersonation,
                brand_score,
                brand_reasons,
                matched_brand,
            ) = _detect_brand_impersonation(
                hostname=hostname,
                subdomain=subdomain,
                domain_label=domain_label,
                registered_domain=registered_domain,
                path_query=path_query,
                brands=self.brands,
                official_domains=self.official_domains,
                has_credential_context=has_credential_keywords,
                has_risky_path_context=(suspicious_tld or unencrypted_http or has_at_symbol),
            )
            score += brand_score
            reasons.extend(brand_reasons)

        # Strict exact registered-domain check for curated offline global trusted domains
        is_trusted_global = (
            not is_ip
            and shortlink_status != "unknown"
            and bool(registered_domain)
            and registered_domain.lower().rstrip(".") in self.trusted_domains
        )

        # Non-government '.gov' lure rule (hostname tokens on non-.gov/.gov.in/.nic.in domains)
        is_gov_suffix = (
            suffix in ("gov", "gov.in", "nic.in", "mil.in")
            or suffix.endswith(".gov")
            or suffix.endswith(".gov.in")
            or suffix.endswith(".nic.in")
        )
        non_gov_lure = False
        if (
            not is_ip
            and shortlink_status != "unknown"
            and not is_gov_suffix
            and not is_official
            and not is_trusted_global
            and not brand_impersonation
        ):
            host_tok_set = set(host_tokens)
            domain_compact = re.sub(r"[^a-z0-9]", "", f"{subdomain}{domain_label}".lower())
            matched_gov_tok = sorted(host_tok_set & GOV_LURE_EXACT_TOKENS)
            if not matched_gov_tok:
                matched_gov_tok = [
                    frag for frag in GOV_LURE_COMPOUND_FRAGMENTS if frag in domain_compact
                ]
            if matched_gov_tok:
                non_gov_lure = True
                score += 25
                reasons.append(
                    f"government-lure token(s) ({', '.join(matched_gov_tok[:3])}) "
                    f"on non-government domain '{registered_domain}'"
                )

        # High-abuse free-hosting parent domain combined with suspicious subdomain
        free_host_suspicious = False
        if (
            not is_ip
            and shortlink_status != "unknown"
            and registered_domain in FREE_HOST_DOMAINS
            and subdomain
        ):
            sub_tok_set = set(_tokenize(subdomain))
            matched_sub_toks = sorted(sub_tok_set & FREE_HOST_SUSPICIOUS_SUBDOMAIN_TOKENS)
            if matched_sub_toks:
                free_host_suspicious = True
                score += 20
                reasons.append(
                    f"suspicious subdomain ({', '.join(matched_sub_toks[:3])}) "
                    f"on free-hosting domain '{registered_domain}'"
                )

        # Severe signals disable benign length/keyword softening and domain guardrails
        has_severe_signal = (
            unencrypted_http
            or has_at_symbol
            or has_punycode
            or is_ip
            or suspicious_tld
            or unusual_port
            or has_open_redirect
        )
        is_clean_https = (
            scheme == "https" and not has_severe_signal and not brand_impersonation
        )

        # Soften/suppress URL length penalties on clean HTTPS URLs
        url_length = len(target_url)
        if is_clean_https:
            if url_length >= 120:
                score += 5
                reasons.append(f"long HTTPS URL ({url_length} chars)")
        else:
            if url_length >= 120:
                score += 20
                reasons.append(f"excessively long URL ({url_length} chars)")
            elif url_length >= 75:
                score += 10
                reasons.append(f"long URL ({url_length} chars)")

        # Context-aware credential keyword scoring
        if has_credential_keywords:
            kw_preview = ", ".join(matched_cred_keywords[:4])
            if is_official and not has_severe_signal:
                # Official brand login pages legitimately contain words like 'login'
                score = min(score, 5)
                score += 5
                reasons.append(
                    f"credential-related keyword on verified official domain ({kw_preview})"
                )
            elif (
                bool(host_cred_keywords)
                or has_severe_signal
                or brand_impersonation
            ):
                kw_score = min(30, 12 + (len(matched_cred_keywords) - 1) * 6)
                score += kw_score
                reasons.append(f"credential-related keyword(s): {kw_preview}")
                if unencrypted_http:
                    score += 10
                    reasons.append("credential-related keyword(s) over unencrypted HTTP")
            else:
                # Path/query-only credential keyword(s) on a clean HTTPS domain
                kw_score = min(5, 3 + (len(path_cred_keywords) - 1))
                score += kw_score
                reasons.append(
                    f"credential-related keyword(s) in path/query on clean HTTPS domain: {kw_preview}"
                )

        # IP-host escalation combinations (IP alone is NOT proof of phishing)
        if is_ip:
            if unencrypted_http:
                score += 20
                reasons.append("IP host combined with unencrypted HTTP")
            if unusual_port:
                score += 20
                reasons.append(f"IP host combined with unusual port ({port})")
            if set(path_query_tokens) & CREDENTIAL_KEYWORDS:
                score += 25
                reasons.append("IP host combined with credential-related path/query")

        # Floor score for unknown short links so they are never treated as safe
        if shortlink_status == "unknown":
            score = max(score, 50)

        # Cap verified official brand domains with zero severe signals at <= 10
        if is_official and not has_severe_signal:
            score = min(score, 10)

        rule_score = int(max(0, min(100, round(score))))

        return RuleResult(
            rule_score=rule_score,
            reasons=reasons,
            manual_review=manual_review,
            is_shortlink=is_shortlink,
            shortlink_status=shortlink_status,
            resolved_url=resolved_url,
            analyzed_url=target_url,
            signals={
                "scheme": scheme,
                "hostname": hostname,
                "registered_domain": registered_domain,
                "port": port,
                "is_ip_host": is_ip,
                "ip_version": ip_version,
                "is_official_brand_domain": is_official,
                "is_trusted_global_domain": is_trusted_global,
                "brand_impersonation": brand_impersonation,
                "matched_brand": matched_brand,
                "suspicious_tld": suspicious_tld,
                "has_at_symbol": has_at_symbol,
                "has_punycode": has_punycode,
                "has_open_redirect": has_open_redirect,
                "has_severe_signal": has_severe_signal,
                "non_gov_lure": non_gov_lure,
                "free_host_suspicious": free_host_suspicious,
                "hyphen_count": hyphen_count,
                "unusual_port": unusual_port,
                "unencrypted_http": unencrypted_http,
                "excessive_subdomains": excessive_subdomains,
                "url_length": url_length,
                "credential_keywords": matched_cred_keywords,
                "host_credential_keywords": host_cred_keywords,
                "path_credential_keywords": path_cred_keywords,
                "is_shortlink": is_shortlink,
                "shortlink_status": shortlink_status,
            },
        )


_DEFAULT_ENGINE: RuleEngine | None = None


def get_default_rule_engine() -> RuleEngine:
    global _DEFAULT_ENGINE
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = RuleEngine()
    return _DEFAULT_ENGINE


def evaluate_url_rules(
    url: str,
    *,
    brand_list_path: str | Path | None = None,
    shortlink_map_path: str | Path | None = None,
    trusted_domains_path: str | Path | None = None,
) -> RuleResult:
    """Convenience function to evaluate a URL with the offline rule engine."""
    if (
        brand_list_path is None
        and shortlink_map_path is None
        and trusted_domains_path is None
    ):
        return get_default_rule_engine().evaluate(url)
    return RuleEngine(
        brand_list_path=brand_list_path,
        shortlink_map_path=shortlink_map_path,
        trusted_domains_path=trusted_domains_path,
    ).evaluate(url)
