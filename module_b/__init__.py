"""QRakshak Module B: Offline URL Phishing Intelligence."""

from module_b.url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml, refang_url

__all__ = ["analyze_url", "normalize_url_for_ml", "refang_url", "ML_URL_NORMALIZATION_NAME"]
