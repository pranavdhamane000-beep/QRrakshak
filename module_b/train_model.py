"""Reproducible ML training & evaluation pipeline for QRakshak Module B.

Primary dataset: UCI PhiUSIIL Phishing URL Dataset (ID 967).
Optional augmentation: --extra-data-path accepts one or more raw-URL CSV or
JSON/JSONL datasets (e.g., malicious_phish.csv, ealvaradob urls.json,
PhishBD_2026.csv) to improve real-world deep-path benign generalization.

Critical dataset discipline:
- Uses ONLY the raw URL column (URL/url/text) and label/type column.
  All non-URL webpage-derived features (e.g., PhiUSIIL's 54 features) are
  explicitly dropped and logged.
- Automatically refangs defanged URLs (e.g., ``hxxp://``, ``hxxps://``, ``[.]``)
  during ingestion before normalization.
- Standardizes ALL datasets to binary target ``y = 1`` (phishing) and
  ``y = 0`` (legitimate), verifying PhiUSIIL's inverted convention
  (raw ``0 = phishing, 1 = legitimate``) empirically.
- Applies shared ``normalize_url_for_ml`` (``strip_scheme_and_www``) for
  train/inference parity.
- Deduplicates exact raw URLs AND normalized ML URLs across ALL sources,
  dropping ANY URL with conflicting labels across or within datasets.
- Splits train/test with ``GroupShuffleSplit`` grouped by offline-extracted
  registered domain to guarantee ``domain_overlap_count == 0`` and
  ``normalized_url_overlap_count == 0``.
- Fits ``TfidfVectorizer`` strictly on the training split only.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import FeatureUnion

try:
    from module_b.rule_engine import detect_ip_host, extract_domain_parts, parse_and_validate_url
    from module_b.url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml, refang_url
except ImportError:
    from rule_engine import detect_ip_host, extract_domain_parts, parse_and_validate_url
    from url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml, refang_url

MODULE_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = MODULE_DIR / "artifacts"

_STRING_BENIGN_LABELS = frozenset({"benign", "legitimate", "legit", "safe", "ham", "good", "0"})
_STRING_PHISHING_LABELS = frozenset({"phishing", "phish", "1"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_group_domain(url: str) -> str:
    """Extract registered domain (or IP literal) strictly offline for GroupShuffleSplit."""
    is_valid, _, parsed, _ = parse_and_validate_url(url)
    if is_valid and parsed is not None and parsed.hostname:
        host = parsed.hostname.lower().rstrip(".")
        is_ip, _, norm_ip = detect_ip_host(host)
        if is_ip and norm_ip:
            return f"ip:{norm_ip}"
        _, _, _, registered = extract_domain_parts(host)
        return registered or host

    # Fallback for schemeless URLs (e.g., malicious_phish.csv, ealvaradob urls.json)
    clean = str(url).strip().lower()
    if "://" in clean:
        clean = clean.split("://", 1)[1]
    authority = clean.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("[") and "]" in authority:
        host = authority[1 : authority.index("]")]
    else:
        host = authority.split(":", 1)[0]
    if host.startswith("www."):
        host = host[4:]
    host = host.rstrip(".")
    is_ip, _, norm_ip = detect_ip_host(host)
    if is_ip and norm_ip:
        return f"ip:{norm_ip}"
    _, _, _, registered = extract_domain_parts(host)
    return registered or host or "unknown"


def _find_column(columns: list[str], candidates: tuple[str, ...]) -> str:
    lower_map = {c.strip().lower(): c for c in columns}
    for cand in candidates:
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    raise ValueError(f"Could not find any of columns {candidates} in header: {columns}")


def _compute_slash_rates(norm_urls: pd.Series, y_phish: pd.Series) -> dict[str, float]:
    has_slash = norm_urls.str.contains("/", regex=False)
    legit_mask = y_phish == 0
    phish_mask = y_phish == 1
    return {
        "legitimate_0": round(float(has_slash[legit_mask].mean()), 4) if legit_mask.any() else 0.0,
        "phishing_1": round(float(has_slash[phish_mask].mean()), 4) if phish_mask.any() else 0.0,
        "overall": round(float(has_slash.mean()), 4) if len(has_slash) else 0.0,
    }


def _read_tabular_file(data_path: Path) -> pd.DataFrame:
    """Read raw URL dataset from CSV, JSON array, or JSONL."""
    suffix = data_path.suffix.lower()
    if suffix == ".csv":
        return pd.read_csv(data_path, low_memory=False)
    if suffix in (".jsonl", ".ndjson"):
        return pd.read_json(data_path, lines=True)
    if suffix == ".json":
        with data_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, list):
            raise ValueError(f"Expected JSON list of objects in {data_path}, got {type(data)}")
        return pd.DataFrame(data)
    raise ValueError(f"Unsupported dataset format '{suffix}' for {data_path} (use .csv, .json, or .jsonl)")


def _infer_and_verify_phishing_label(
    df: pd.DataFrame,
    url_col: str,
    label_col: str,
    requested_phishing_label: str,
) -> tuple[int, dict[str, Any]]:
    """Inspect binary label convention empirically so class 1 ALWAYS means phishing."""
    unique_labels = sorted(df[label_col].unique().tolist())
    if unique_labels != [0, 1]:
        raise ValueError(f"Expected binary labels [0, 1], found {unique_labels}")

    stats: dict[str, dict[str, Any]] = {}
    for lbl in unique_labels:
        subset = df.loc[df[label_col] == lbl, url_col].astype(str)
        lower_sub = subset.str.lower()
        norm_sub = subset.map(normalize_url_for_ml)
        stats[str(lbl)] = {
            "count": int(len(subset)),
            "https_rate": round(float(lower_sub.str.startswith("https://").mean()), 4),
            "has_slash_rate": round(float(norm_sub.str.contains("/", regex=False).mean()), 4),
            "mean_url_length": round(float(subset.str.len().mean()), 2),
            "ip_host_rate": round(
                float(lower_sub.str.contains(r"://\d{1,3}(?:\.\d{1,3}){3}", regex=True).mean()), 4
            ),
            "sample_urls": subset.head(3).tolist(),
        }

    score_0_phish = (
        (1.0 - stats["0"]["https_rate"])
        + stats["0"]["ip_host_rate"] * 5.0
        + stats["0"]["mean_url_length"] / 100.0
    )
    score_1_phish = (
        (1.0 - stats["1"]["https_rate"])
        + stats["1"]["ip_host_rate"] * 5.0
        + stats["1"]["mean_url_length"] / 100.0
    )
    empirical_phishing = 0 if score_0_phish >= score_1_phish else 1

    if requested_phishing_label == "auto":
        phishing_label = empirical_phishing
        source = "auto_empirical_check"
    else:
        phishing_label = int(requested_phishing_label)
        source = "explicit_cli_override"

    convention_info = {
        "raw_phishing_label": phishing_label,
        "raw_legitimate_label": 1 - phishing_label,
        "detection_source": source,
        "empirical_phishing_label": empirical_phishing,
        "agrees_with_empirical": phishing_label == empirical_phishing,
        "uci_phiusiil_documented_convention": "In UCI PhiUSIIL (ID 967), raw label 0 = phishing, 1 = legitimate.",
        "model_positive_class": "y=1 represents phishing; ml_probability = P(phishing)",
        "per_raw_label_stats": stats,
    }
    return phishing_label, convention_info


def _load_standardized_dataset(
    data_path: Path,
    source_name: str,
    phishing_label_arg: str = "auto",
    max_benign: int | None = None,
    seed: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load a raw-URL dataset and standardize to ['url', 'y', 'source'] with y=1 phishing."""
    if not data_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {data_path}")

    print(f"[train] Loading {source_name} from {data_path} ...")
    raw_df = _read_tabular_file(data_path)
    all_columns = list(raw_df.columns)
    url_col = _find_column(all_columns, ("raw_url", "URL", "url", "urls", "text"))
    label_col = _find_column(
        all_columns, ("label", "Label", "type", "Type", "target", "status", "class", "category")
    )
    dropped_columns = [c for c in all_columns if c not in (url_col, label_col)]

    df = raw_df[[url_col, label_col]].copy()
    initial_rows = len(df)
    missing_url_rows = int(df[url_col].isna().sum())
    missing_label_rows = int(df[label_col].isna().sum())

    df = df.dropna(subset=[url_col, label_col])
    raw_series = df[url_col].astype(str).str.strip()
    df[url_col] = raw_series.map(refang_url)
    refanged_url_count = int((df[url_col] != raw_series).sum())
    df = df[df[url_col] != ""]

    numeric_labels = pd.to_numeric(df[label_col], errors="coerce")
    is_numeric_binary = (
        numeric_labels.notna().all() and set(numeric_labels.astype(int).unique()).issubset({0, 1})
    )

    dropped_non_phish_classes: dict[str, int] = {}
    convention_info: dict[str, Any]
    if is_numeric_binary:
        df[label_col] = numeric_labels.astype(int)
        phishing_label, convention_info = _infer_and_verify_phishing_label(
            df, url_col, label_col, phishing_label_arg
        )
        y = (df[label_col].to_numpy() == phishing_label).astype(int)
        out = pd.DataFrame({"url": df[url_col].to_numpy(), "y": y, "source": source_name})
    else:
        lbl_str = df[label_col].astype(str).str.strip().str.lower()
        raw_counts = lbl_str.value_counts().to_dict()
        keep_benign = lbl_str.isin(_STRING_BENIGN_LABELS)
        keep_phish = lbl_str.isin(_STRING_PHISHING_LABELS)
        keep_mask = keep_benign | keep_phish
        dropped_mask = ~keep_mask
        if dropped_mask.any():
            dropped_non_phish_classes = {
                str(k): int(v) for k, v in lbl_str[dropped_mask].value_counts().items()
            }
        kept_urls = df.loc[keep_mask, url_col].to_numpy()
        kept_y = keep_phish.loc[keep_mask].astype(int).to_numpy()
        out = pd.DataFrame({"url": kept_urls, "y": kept_y, "source": source_name})
        convention_info = {
            "label_type": "string_categorical",
            "raw_label_counts": {str(k): int(v) for k, v in raw_counts.items()},
            "mapped_legitimate_0": sorted(_STRING_BENIGN_LABELS & set(raw_counts.keys())),
            "mapped_phishing_1": sorted(_STRING_PHISHING_LABELS & set(raw_counts.keys())),
            "dropped_classes": dropped_non_phish_classes,
            "model_positive_class": "y=1 represents phishing; ml_probability = P(phishing)",
        }

    benign_subsampled_from: int | None = None
    if max_benign is not None:
        benign_df = out[out["y"] == 0]
        if len(benign_df) > max_benign:
            benign_subsampled_from = int(len(benign_df))
            phish_df = out[out["y"] == 1]
            benign_df = benign_df.sample(n=max_benign, random_state=seed)
            out = pd.concat([benign_df, phish_df], ignore_index=True)

    norm_preview = out["url"].map(normalize_url_for_ml)
    slash_rates = _compute_slash_rates(norm_preview, out["y"])
    meta = {
        "source_name": source_name,
        "data_path": str(data_path),
        "total_columns": len(all_columns),
        "used_columns": [url_col, label_col],
        "dropped_columns_count": len(dropped_columns),
        "dropped_columns": dropped_columns,
        "initial_rows": initial_rows,
        "missing_url_rows": missing_url_rows,
        "missing_label_rows": missing_label_rows,
        "refanged_url_count": refanged_url_count,
        "rows_retained": int(len(out)),
        "legitimate_count_0": int((out["y"] == 0).sum()),
        "phishing_count_1": int((out["y"] == 1).sum()),
        "benign_subsampled_from": benign_subsampled_from,
        "dropped_non_phish_classes": dropped_non_phish_classes,
        "has_slash_rate": slash_rates,
        "label_convention": convention_info,
    }
    print(
        f"[train] Loaded {source_name}: {len(out)} rows "
        f"(legit={meta['legitimate_count_0']}, phish={meta['phishing_count_1']}, "
        f"refanged={refanged_url_count}, benign_slash={slash_rates['legitimate_0']:.4f}, "
        f"phish_slash={slash_rates['phishing_1']:.4f})"
    )
    return out, meta


def build_vectorizer() -> FeatureUnion:
    """Build combined character + word n-gram TF-IDF vectorizer for normalized URLs."""
    char_vec = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=3,
        max_features=120_000,
        sublinear_tf=True,
        lowercase=True,
    )
    word_vec = TfidfVectorizer(
        analyzer="word",
        token_pattern=r"[a-zA-Z0-9]{2,}",
        ngram_range=(1, 2),
        min_df=3,
        max_features=40_000,
        sublinear_tf=True,
        lowercase=True,
    )
    return FeatureUnion(
        transformer_list=[
            ("char", char_vec),
            ("word", word_vec),
        ]
    )


def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray | None,
) -> dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    has_both = len(np.unique(y_true)) == 2
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "fpr": round(fpr, 4),
        "confusion_matrix": {
            "labels": ["legitimate (0)", "phishing (1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4)
        if (y_prob is not None and has_both)
        else None,
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4)
        if (y_prob is not None and has_both)
        else None,
    }


def train_pipeline(
    data_path: Path,
    output_dir: Path,
    test_size: float = 0.2,
    seed: int = 42,
    phishing_label_arg: str = "auto",
    c_value: float = 3.0,
    extra_data_paths: list[Path] | Path | None = None,
    extra_phishing_labels: list[str] | str | None = None,
    extra_max_benign: int | None = None,
) -> dict[str, Any]:
    primary_df, primary_meta = _load_standardized_dataset(
        data_path=data_path,
        source_name="primary_phiusiil",
        phishing_label_arg=phishing_label_arg,
        seed=seed,
    )

    dfs = [primary_df]
    source_metas = [primary_meta]

    # Normalize extra_data_paths to list[Path]
    extras: list[Path] = []
    if isinstance(extra_data_paths, Path):
        extras = [extra_data_paths]
    elif extra_data_paths:
        extras = list(extra_data_paths)

    # Normalize per-extra phishing label hints
    extra_labels: list[str] = []
    if isinstance(extra_phishing_labels, str):
        extra_labels = [extra_phishing_labels]
    elif extra_phishing_labels:
        extra_labels = list(extra_phishing_labels)

    for idx, extra_path in enumerate(extras):
        lbl_hint = extra_labels[idx] if idx < len(extra_labels) else "auto"
        src_label = f"extra_{idx + 1}_{extra_path.stem.lower()}"
        extra_df, extra_meta = _load_standardized_dataset(
            data_path=extra_path,
            source_name=src_label,
            phishing_label_arg=lbl_hint,
            max_benign=extra_max_benign,
            seed=seed,
        )
        dfs.append(extra_df)
        source_metas.append(extra_meta)

    df = pd.concat(dfs, ignore_index=True)
    rows_before_dedup = len(df)

    # 1) Deduplicate exact raw (refanged) URLs (drop conflicting labels)
    raw_label_nunique = df.groupby("url")["y"].nunique()
    conflicting_raw_urls = set(raw_label_nunique[raw_label_nunique > 1].index)
    conflicting_raw_rows_removed = 0
    if conflicting_raw_urls:
        mask_conflict = df["url"].isin(conflicting_raw_urls)
        conflicting_raw_rows_removed = int(mask_conflict.sum())
        df = df[~mask_conflict]

    before_raw_dedup = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    exact_duplicates_removed = before_raw_dedup - len(df)

    # 2) Apply shared ML URL normalization ('strip_scheme_and_www') and deduplicate again
    df["norm_url"] = df["url"].map(normalize_url_for_ml)
    df = df[df["norm_url"] != ""].reset_index(drop=True)

    norm_label_nunique = df.groupby("norm_url")["y"].nunique()
    conflicting_norm_urls = set(norm_label_nunique[norm_label_nunique > 1].index)
    conflicting_norm_rows_removed = 0
    if conflicting_norm_urls:
        mask_norm_conflict = df["norm_url"].isin(conflicting_norm_urls)
        conflicting_norm_rows_removed = int(mask_norm_conflict.sum())
        df = df[~mask_norm_conflict]

    before_norm_dedup = len(df)
    df = df.drop_duplicates(subset=["norm_url"], keep="first").reset_index(drop=True)
    normalized_duplicates_removed = before_norm_dedup - len(df)

    print(
        f"[train] Deduplication: raw_conflicts={conflicting_raw_rows_removed}, "
        f"exact_dups={exact_duplicates_removed}, norm_conflicts={conflicting_norm_rows_removed}, "
        f"norm_dups={normalized_duplicates_removed} -> {len(df)} unique normalized URLs."
    )

    merged_slash_rates = _compute_slash_rates(df["norm_url"], df["y"])
    print(
        f"[train] Merged has_slash_rate: legitimate_0={merged_slash_rates['legitimate_0']:.4f}, "
        f"phishing_1={merged_slash_rates['phishing_1']:.4f}, "
        f"overall={merged_slash_rates['overall']:.4f}"
    )

    y = df["y"].to_numpy().astype(int)
    norm_urls = df["norm_url"].to_numpy()
    raw_urls = df["url"].to_numpy()
    sources = df["source"].to_numpy()

    # Extract registered domains strictly offline for leak-free GroupShuffleSplit
    print("[train] Extracting registered domains offline for leak-free group split ...")
    groups = np.array([_extract_group_domain(u) for u in raw_urls])
    unique_domains = int(len(np.unique(groups)))

    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    train_idx, test_idx = next(splitter.split(norm_urls, y, groups=groups))

    X_train_ml, X_test_ml = norm_urls[train_idx], norm_urls[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]
    test_sources = sources[test_idx]

    train_domains = set(groups[train_idx].tolist())
    test_domains = set(groups[test_idx].tolist())
    domain_overlap = train_domains & test_domains
    normalized_url_overlap = len(set(X_train_ml.tolist()) & set(X_test_ml.tolist()))
    print(
        f"[train] Split complete: train={len(X_train_ml)} ({len(train_domains)} domains), "
        f"test={len(X_test_ml)} ({len(test_domains)} domains), "
        f"domain_overlap={len(domain_overlap)}, norm_url_overlap={normalized_url_overlap}"
    )

    # Strict featurization ordering: fit vectorizer ONLY on training split
    print(
        f"[train] Fitting TfidfVectorizer (char_wb 3-5 + word 1-2) on normalized train split "
        f"('{ML_URL_NORMALIZATION_NAME}') ..."
    )
    vectorizer = build_vectorizer()
    X_train = vectorizer.fit_transform(X_train_ml)
    X_test = vectorizer.transform(X_test_ml)

    baseline = DummyClassifier(strategy="most_frequent")
    baseline.fit(X_train, y_train)
    base_pred = baseline.predict(X_test)
    base_prob = baseline.predict_proba(X_test)[:, 1]
    baseline_metrics = _compute_metrics(y_test, base_pred, base_prob)

    print(f"[train] Training LogisticRegression (C={c_value}, max_iter=1000) ...")
    model = LogisticRegression(
        C=c_value,
        max_iter=1000,
        solver="lbfgs",
        random_state=seed,
    )
    model.fit(X_train, y_train)

    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= 0.5).astype(int)
    metrics = _compute_metrics(y_test, y_pred, y_prob)

    metrics_by_source: dict[str, dict[str, Any]] = {}
    for src_name in sorted(set(test_sources.tolist())):
        mask = test_sources == src_name
        metrics_by_source[src_name] = {
            "test_rows": int(mask.sum()),
            **_compute_metrics(y_test[mask], y_pred[mask], y_prob[mask]),
        }

    feature_names = vectorizer.get_feature_names_out()
    coefs = model.coef_[0]
    top_phish_idx = np.argsort(coefs)[-15:][::-1]
    top_legit_idx = np.argsort(coefs)[:15]
    top_features = {
        "phishing_indicators": [
            {"feature": str(feature_names[i]), "weight": round(float(coefs[i]), 4)}
            for i in top_phish_idx
        ],
        "legitimate_indicators": [
            {"feature": str(feature_names[i]), "weight": round(float(coefs[i]), 4)}
            for i in top_legit_idx
        ],
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    vec_path = output_dir / "vectorizer.joblib"
    model_path = output_dir / "model.joblib"
    report_path = output_dir / "eval_report.json"

    joblib.dump(vectorizer, vec_path, compress=3)
    joblib.dump(model, model_path, compress=3)

    report: dict[str, Any] = {
        "created_at_utc": _utc_now_iso(),
        "dataset": {
            "name": (
                f"UCI PhiUSIIL (ID 967) + {len(extras)} Extra Raw-URL Dataset(s)"
                if extras
                else "UCI PhiUSIIL Phishing URL Dataset (ID 967)"
            ),
            "data_path": str(data_path),
            "extra_data_paths": [str(p) for p in extras],
            "used_columns": primary_meta["used_columns"],
            "dropped_columns_count": primary_meta["dropped_columns_count"],
            "dropped_columns": primary_meta["dropped_columns"],
            "sources": source_metas,
            "rows_before_dedup": rows_before_dedup,
            "conflicting_label_rows_removed": conflicting_raw_rows_removed,
            "exact_duplicates_removed": exact_duplicates_removed,
            "conflicting_normalized_rows_removed": conflicting_norm_rows_removed,
            "normalized_url_duplicates_removed": normalized_duplicates_removed,
            "unique_urls_used": int(len(df)),
            "unique_registered_domains": unique_domains,
            "merged_has_slash_rate": merged_slash_rates,
        },
        "label_convention": primary_meta["label_convention"],
        "split": {
            "strategy": "GroupShuffleSplit by offline-extracted registered domain",
            "test_size_requested": test_size,
            "random_seed": seed,
            "train_rows": int(len(X_train_ml)),
            "test_rows": int(len(X_test_ml)),
            "train_unique_domains": len(train_domains),
            "test_unique_domains": len(test_domains),
            "domain_overlap_count": len(domain_overlap),
            "normalized_url_overlap_count": normalized_url_overlap,
            "train_phishing_rate": round(float(y_train.mean()), 4),
            "test_phishing_rate": round(float(y_test.mean()), 4),
            "train_class_counts": {
                "legitimate_0": int((y_train == 0).sum()),
                "phishing_1": int((y_train == 1).sum()),
            },
            "test_class_counts": {
                "legitimate_0": int((y_test == 0).sum()),
                "phishing_1": int((y_test == 1).sum()),
            },
        },
        "model": {
            "vectorizer": "FeatureUnion(char_wb TfidfVectorizer 3-5, word TfidfVectorizer 1-2)",
            "ml_url_normalization": ML_URL_NORMALIZATION_NAME,
            "classifier": "LogisticRegression",
            "hyperparameters": {"C": c_value, "max_iter": 1000, "solver": "lbfgs"},
            "vocabulary_size": int(len(feature_names)),
            "decision_threshold": 0.5,
            "artifacts": {
                "vectorizer": str(vec_path),
                "model": str(model_path),
            },
        },
        "metrics": metrics,
        "metrics_by_source": metrics_by_source,
        "baseline_majority_class_metrics": baseline_metrics,
        "classification_report": classification_report(
            y_test, y_pred, target_names=["legitimate", "phishing"], output_dict=True, zero_division=0
        ),
        "top_features": top_features,
    }

    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(
        f"[train] DONE | Precision={metrics['precision']:.4f} "
        f"Recall={metrics['recall']:.4f} F1={metrics['f1']:.4f} "
        f"Accuracy={metrics['accuracy']:.4f} FPR={metrics['fpr']:.4f} "
        f"ROC-AUC={metrics['roc_auc']:.4f} PR-AUC={metrics['pr_auc']:.4f}"
    )
    print(f"[train] Saved artifacts to {output_dir}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train offline TF-IDF + LogisticRegression URL phishing model."
    )
    parser.add_argument(
        "--data-path",
        type=Path,
        required=True,
        help="Path to primary UCI PhiUSIIL Phishing URL Dataset CSV file.",
    )
    parser.add_argument(
        "--extra-data-path",
        type=Path,
        nargs="+",
        default=None,
        help="One or more extra raw-URL dataset paths (.csv, .json, or .jsonl).",
    )
    parser.add_argument(
        "--extra-max-benign",
        type=int,
        default=None,
        help="Optional cap on benign rows sampled per extra dataset.",
    )
    parser.add_argument(
        "--extra-phishing-label",
        choices=("auto", "0", "1"),
        nargs="+",
        default=None,
        help="Per-extra-dataset raw label representing phishing when binary 0/1 (matches --extra-data-path order).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory to write vectorizer.joblib, model.joblib, and eval_report.json.",
    )
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--c-value", type=float, default=3.0)
    parser.add_argument(
        "--phishing-label",
        choices=("auto", "0", "1"),
        default="auto",
        help="Raw CSV label representing phishing for primary dataset ('auto' verifies empirically).",
    )
    args = parser.parse_args()
    train_pipeline(
        data_path=args.data_path,
        output_dir=args.output_dir,
        test_size=args.test_size,
        seed=args.seed,
        phishing_label_arg=args.phishing_label,
        c_value=args.c_value,
        extra_data_paths=args.extra_data_path,
        extra_phishing_labels=args.extra_phishing_label,
        extra_max_benign=args.extra_max_benign,
    )


if __name__ == "__main__":
    main()
