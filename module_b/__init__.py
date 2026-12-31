"""QRakshak Module B: Offline URL Phishing Intelligence."""

from module_b.text_analyzer import analyze_message_text
from module_b.url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml, refang_url

__all__ = [
    "analyze_url",
    "analyze_message_text",
    "normalize_url_for_ml",
    "refang_url",
    "ML_URL_NORMALIZATION_NAME",
]
