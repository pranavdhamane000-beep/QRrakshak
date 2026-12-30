"""Shared URL normalization for ML featurization (train + inference parity).

Important:
- Used ONLY for the lexical TF-IDF ML pipeline (``train_model.py`` and
  ``url_analyzer.py``).
- The offline rule engine (``rule_engine.py``) MUST continue receiving the
  original unstripped URL so TLS checks (``http://`` vs ``https://``),
  IP-host combinations, short-link lookups, and brand rules operate on the
  exact raw input.
"""

from __future__ import annotations

import re

ML_URL_NORMALIZATION_NAME = "strip_scheme_and_www"

_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_DEFANG_HXXPS_RE = re.compile(r"^hxxps://", re.IGNORECASE)
_DEFANG_HXXP_RE = re.compile(r"^hxxp://", re.IGNORECASE)
_AUTHORITY_SPLIT_RE = re.compile(r"[/?#]")


def refang_url(url: str) -> str:
    """Refang defanged dataset URLs (e.g., PhishBD_2026 ``hxxps://``, ``[.]``).

    Used strictly during offline dataset ingestion in ``train_model.py`` before
    ``normalize_url_for_ml``; zero network access is ever performed.
    """
    if not isinstance(url, str):
        return ""
    s = url.strip()
    if not s:
        return ""
    s = _DEFANG_HXXPS_RE.sub("https://", s, count=1)
    s = _DEFANG_HXXP_RE.sub("http://", s, count=1)
    s = (
        s.replace("[.]", ".")
        .replace("(.)", ".")
        .replace("{.}", ".")
        .replace("[:]", ":")
    )
    return s


def normalize_url_for_ml(url: str) -> str:
    """Normalize a raw URL string for lexical ML vectorization.

    Steps:
    1. Strip leading/trailing whitespace.
    2. Strip leading ``http://`` or ``https://`` scheme (case-insensitive).
    3. Lowercase the host/authority portion.
    4. Strip a leading ``www.`` from the host/authority.
    5. Preserve the path, query, and fragment structure unchanged.
    """
    if not isinstance(url, str):
        return ""
    cleaned = url.strip()
    if not cleaned:
        return ""

    without_scheme = _SCHEME_RE.sub("", cleaned, count=1)

    split_match = _AUTHORITY_SPLIT_RE.search(without_scheme)
    if split_match is not None:
        idx = split_match.start()
        authority = without_scheme[:idx]
        remainder = without_scheme[idx:]
    else:
        authority = without_scheme
        remainder = ""

    authority = authority.lower()
    if authority.startswith("www."):
        authority = authority[4:]

    return f"{authority}{remainder}"
