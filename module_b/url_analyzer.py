"""Main offline inference interface for QRakshak Module B (URL Phishing Intelligence).

Fuses calibrated TF-IDF + LogisticRegression ML probability with the deterministic
offline rule engine into the frozen JSON integration contract.

Strict constraints:
- 100% offline: ZERO outbound network requests, DNS lookups, or live URL visits.
- Never fabricate values: empty/malformed URLs or missing model artifacts return
  controlled error objects with ``ml_probability: None``.
- Local inference latency < 1 second per URL.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np

try:
    from module_b.rule_engine import (
        RuleEngine,
        parse_and_validate_url,
    )
    from module_b.url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml
except ImportError:
    from rule_engine import (
        RuleEngine,
        parse_and_validate_url,
    )
    from url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml

MODULE_DIR = Path(__file__).resolve().parent
DEFAULT_ARTIFACTS_DIR = MODULE_DIR / "artifacts"

# Fusion weights and calibrated risk thresholds (documented in module_b/README.md)
ML_WEIGHT = 0.55
RULE_WEIGHT = 0.45

MEDIUM_THRESHOLD = 0.35
HIGH_THRESHOLD = 0.70

# Pure-ML MEDIUM calibration: when deterministic rule_score == 0, require stronger ML
# confidence before escalating an unseen clean HTTPS URL from LOW to MEDIUM.
PURE_ML_MEDIUM_MIN_PROB = 0.82

# Verified domain guardrail cap (applies only when zero severe rule signals exist)
VERIFIED_DOMAIN_MAX_RULE_SCORE = 20

# High-confidence brand impersonation floor when rule engine flags a lookalike + credential signals
BRAND_IMPERSONATION_RULE_FLOOR = 65
BRAND_IMPERSONATION_FINAL_FLOOR = 0.75

# Critical multi-signal rule severity floor (e.g., IPv4/IPv6 + HTTP + unusual port + credentials)
CRITICAL_RULE_SCORE_FLOOR = 90
CRITICAL_RULE_FINAL_FLOOR = 0.75


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_user_id(user_id: str | None) -> str | None:
    if user_id is None:
        return None
    if not isinstance(user_id, str):
        return str(user_id).strip().lower() or None
    normalized = user_id.strip().lower()
    return normalized if normalized else None


def _score_to_risk_level(final_score: float) -> str:
    if final_score >= HIGH_THRESHOLD:
        return "HIGH"
    if final_score >= MEDIUM_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def _top_ml_lexical_indicators(
    feature_names: Any,
    model: Any,
    feature_vec: Any,
    top_k: int = 3,
) -> list[str]:
    """Extract top positive lexical n-gram contributions driving P(phishing)."""
    if feature_names is None or not hasattr(model, "coef_"):
        return []
    try:
        coefs = model.coef_[0]
        row = feature_vec.tocsr()
        indices = row.indices
        values = row.data
        if len(indices) == 0:
            return []
        contributions = values * coefs[indices]
        pos_mask = contributions > 0
        if not np.any(pos_mask):
            return []
        pos_idx = indices[pos_mask]
        pos_contrib = contributions[pos_mask]
        order = np.argsort(pos_contrib)[::-1]
        indicators: list[str] = []
        seen_tokens: set[str] = set()
        for rank in order:
            raw_name = str(feature_names[pos_idx[rank]])
            token = raw_name.split("__", 1)[-1].strip()
            if not token or token in seen_tokens:
                continue
            seen_tokens.add(token)
            indicators.append(f"ML lexical indicator: '{token}'")
            if len(indicators) >= top_k:
                break
        return indicators
    except Exception:
        return []


class URLAnalyzer:
    """Caches offline vectorizer, model, and rule engine for fast local inference."""

    def __init__(
        self,
        artifacts_dir: str | Path | None = None,
        brand_list_path: str | Path | None = None,
        shortlink_map_path: str | Path | None = None,
        trusted_domains_path: str | Path | None = None,
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else DEFAULT_ARTIFACTS_DIR
        self.rule_engine = RuleEngine(
            brand_list_path=brand_list_path,
            shortlink_map_path=shortlink_map_path,
            trusted_domains_path=trusted_domains_path,
        )
        self._vectorizer: Any = None
        self._model: Any = None
        self._feature_names: Any = None
        self._load_error: str | None = None
        self._loaded: bool = False

    def _ensure_model_loaded(self) -> tuple[Any | None, Any | None, str | None]:
        if self._loaded:
            return self._vectorizer, self._model, self._load_error

        vec_path = self.artifacts_dir / "vectorizer.joblib"
        model_path = self.artifacts_dir / "model.joblib"
        missing = [str(p.name) for p in (vec_path, model_path) if not p.exists()]
        if missing:
            self._load_error = (
                f"missing model artifact(s) in '{self.artifacts_dir}': {', '.join(missing)}"
            )
            self._loaded = True
            return None, None, self._load_error

        try:
            vec = joblib.load(vec_path)
            mdl = joblib.load(model_path)
            if not (hasattr(vec, "transform") and hasattr(mdl, "predict_proba")):
                self._vectorizer = None
                self._model = None
                self._feature_names = None
                self._load_error = "incompatible model artifact(s)"
            else:
                self._vectorizer = vec
                self._model = mdl
                if hasattr(self._vectorizer, "get_feature_names_out"):
                    self._feature_names = self._vectorizer.get_feature_names_out()
                self._load_error = None
        except Exception as exc:
            self._vectorizer = None
            self._model = None
            self._feature_names = None
            self._load_error = f"failed to load model artifacts: {exc}"
        self._loaded = True
        return self._vectorizer, self._model, self._load_error

    def preload(self) -> bool:
        """Eagerly load and validate model artifacts during API worker startup."""
        vectorizer, model, _ = self._ensure_model_loaded()
        return vectorizer is not None and model is not None

    def analyze(
        self,
        url: str,
        email_id: str | None = None,
        user_id: str | None = None,
    ) -> dict[str, Any]:
        """Analyze a single URL offline and return the frozen JSON contract."""
        normalized_user = _normalize_user_id(user_id)
        timestamp = _utc_now_iso()

        is_valid, cleaned_url, _, validation_error = parse_and_validate_url(url)
        if not is_valid or cleaned_url is None:
            return {
                "email_id": email_id,
                "user_id": normalized_user,
                "url": url.strip() if isinstance(url, str) else None,
                "resolved_url": None,
                "ml_probability": None,
                "rule_score": None,
                "final_score": None,
                "risk_level": None,
                "manual_review": True,
                "reasons": [f"invalid or malformed URL: {validation_error}"],
                "timestamp": timestamp,
                "error": f"invalid_url: {validation_error}",
            }

        # Step 1: Run offline rule engine (includes local short-link resolution)
        rule_res = self.rule_engine.evaluate(cleaned_url)
        reasons = list(rule_res.reasons)

        # Step 2: Load ML artifacts (never fabricate ml_probability if missing)
        vectorizer, model, load_error = self._ensure_model_loaded()
        if vectorizer is None or model is None:
            reasons.append(
                f"model artifact unavailable: ml_probability not computed ({load_error})"
            )
            return {
                "email_id": email_id,
                "user_id": normalized_user,
                "url": cleaned_url,
                "resolved_url": rule_res.resolved_url,
                "ml_probability": None,
                "rule_score": rule_res.rule_score,
                "final_score": None,
                "risk_level": None,
                "manual_review": True,
                "reasons": reasons,
                "timestamp": timestamp,
                "error": f"missing_model_artifact: {load_error}",
            }

        # Step 3: Run ML inference on the normalized target URL (resolved URL if short-link mapped).
        # Note: rule_engine above already evaluated the original unstripped URL.
        target_for_ml = normalize_url_for_ml(rule_res.analyzed_url)
        feature_vec = vectorizer.transform([target_for_ml])
        ml_prob_raw = float(model.predict_proba(feature_vec)[0, 1])
        ml_probability = round(max(0.0, min(1.0, ml_prob_raw)), 4)

        # Add top lexical ML indicators when ML assigns meaningful phishing probability
        if ml_probability >= MEDIUM_THRESHOLD:
            reasons.extend(
                _top_ml_lexical_indicators(self._feature_names, model, feature_vec, top_k=3)
            )

        # Step 4: Fuse ML probability and rule score
        rule_norm = rule_res.rule_score / 100.0
        final_score = ML_WEIGHT * ml_probability + RULE_WEIGHT * rule_norm

        # Guardrail A: High-confidence Indian brand impersonation floor
        if (
            rule_res.signals.get("brand_impersonation")
            and rule_res.rule_score >= BRAND_IMPERSONATION_RULE_FLOOR
        ):
            if final_score < BRAND_IMPERSONATION_FINAL_FLOOR:
                final_score = BRAND_IMPERSONATION_FINAL_FLOOR
                reasons.append(
                    "risk guardrail applied: high-confidence Indian brand impersonation"
                )

        # Guardrail A2: Critical multi-signal rule severity floor (rule_score >= 90)
        if (
            rule_res.rule_score >= CRITICAL_RULE_SCORE_FLOOR
            and final_score < CRITICAL_RULE_FINAL_FLOOR
        ):
            final_score = CRITICAL_RULE_FINAL_FLOOR
            reasons.append(
                "risk guardrail applied: critical multi-signal rule severity (rule_score >= 90)"
            )

        final_score = round(max(0.0, min(1.0, final_score)), 4)
        risk_level = _score_to_risk_level(final_score)

        has_severe_signal = (
            bool(rule_res.signals.get("has_severe_signal"))
            or bool(rule_res.signals.get("unencrypted_http"))
            or bool(rule_res.signals.get("has_at_symbol"))
            or bool(rule_res.signals.get("has_punycode"))
            or bool(rule_res.signals.get("is_ip_host"))
            or bool(rule_res.signals.get("suspicious_tld"))
            or bool(rule_res.signals.get("unusual_port"))
            or bool(rule_res.signals.get("has_open_redirect"))
        )

        # Guardrail B: Verified official Indian brand domain (zero severe signals, low rule score)
        # Raw ml_probability is preserved verbatim for auditability; risk_level is capped at LOW
        # because lexical ML can over-score legitimate deep-path/login URLs.
        if (
            rule_res.signals.get("is_official_brand_domain")
            and not has_severe_signal
            and rule_res.rule_score <= VERIFIED_DOMAIN_MAX_RULE_SCORE
            and rule_res.shortlink_status != "unknown"
            and risk_level != "LOW"
        ):
            risk_level = "LOW"
            reasons.append(
                "risk guardrail applied: verified official domain in brand_list.json "
                "(raw ml_probability preserved; risk capped at LOW)"
            )
        # Guardrail B2: Verified global trusted domain (exact registered-domain match, zero severe signals)
        elif (
            rule_res.signals.get("is_trusted_global_domain")
            and not has_severe_signal
            and not rule_res.signals.get("brand_impersonation")
            and rule_res.rule_score <= VERIFIED_DOMAIN_MAX_RULE_SCORE
            and rule_res.shortlink_status != "unknown"
            and risk_level != "LOW"
        ):
            risk_level = "LOW"
            reasons.append(
                "risk guardrail applied: verified trusted domain in trusted_domains.json "
                "(raw ml_probability preserved; risk capped at LOW)"
            )

        # Pure-ML calibration: avoid MEDIUM false positives when rule_score == 0 and ML is moderate
        if (
            rule_res.rule_score == 0
            and rule_res.shortlink_status != "unknown"
            and risk_level == "MEDIUM"
            and ml_probability < PURE_ML_MEDIUM_MIN_PROB
        ):
            risk_level = "LOW"
            reasons.append(
                "risk calibration applied: rule_score == 0 with ml_probability "
                f"{ml_probability:.4f} < {PURE_ML_MEDIUM_MIN_PROB:.2f} (kept LOW)"
            )

        # Guardrail C: Unknown short links must NEVER be marked LOW/safe
        manual_review = rule_res.manual_review
        if rule_res.shortlink_status == "unknown" and risk_level == "LOW":
            risk_level = "MEDIUM"
            manual_review = True
            reasons.append("manual review guardrail: unknown short link cannot be rated LOW")

        if not reasons:
            reasons.append("no suspicious rule or lexical phishing signals detected")

        return {
            "email_id": email_id,
            "user_id": normalized_user,
            "url": cleaned_url,
            "resolved_url": rule_res.resolved_url,
            "ml_probability": ml_probability,
            "rule_score": rule_res.rule_score,
            "final_score": final_score,
            "risk_level": risk_level,
            "manual_review": manual_review,
            "reasons": reasons,
            "timestamp": timestamp,
            "error": None,
        }


_DEFAULT_ANALYZER: URLAnalyzer | None = None


def _get_default_analyzer() -> URLAnalyzer:
    global _DEFAULT_ANALYZER
    if _DEFAULT_ANALYZER is None:
        _DEFAULT_ANALYZER = URLAnalyzer()
    return _DEFAULT_ANALYZER


def analyze_url(
    url: str,
    email_id: str | None = None,
    user_id: str | None = None,
    *,
    artifacts_dir: str | Path | None = None,
    brand_list_path: str | Path | None = None,
    shortlink_map_path: str | Path | None = None,
    trusted_domains_path: str | Path | None = None,
) -> dict[str, Any]:
    """Analyze a URL offline and return the frozen QRakshak Module B JSON contract.

    Args:
        url: Raw URL string extracted from a QR code or email.
        email_id: Originating email identifier (preserved verbatim).
        user_id: User email address (normalized to lowercase).
        artifacts_dir: Optional override directory for model artifacts (testing).
        brand_list_path: Optional override path for brand_list.json (testing).
        shortlink_map_path: Optional override path for shortlink_map.json (testing).
        trusted_domains_path: Optional override path for trusted_domains.json (testing).
    """
    if (
        artifacts_dir is None
        and brand_list_path is None
        and shortlink_map_path is None
        and trusted_domains_path is None
    ):
        return _get_default_analyzer().analyze(url=url, email_id=email_id, user_id=user_id)
    return URLAnalyzer(
        artifacts_dir=artifacts_dir,
        brand_list_path=brand_list_path,
        shortlink_map_path=shortlink_map_path,
        trusted_domains_path=trusted_domains_path,
    ).analyze(url=url, email_id=email_id, user_id=user_id)
