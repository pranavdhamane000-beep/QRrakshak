"""Comprehensive pytest acceptance suite for QRakshak Module B (URL Phishing Intelligence).

Covers:
1. Strict offline guarantee (blocks socket connections during inference & rule evaluation).
2. Frozen output schema & data standards (lowercase user_id, UTC ISO 8601 timestamp, email_id).
3. Controlled error handling (empty/malformed URLs & missing model artifacts -> ml_probability: None).
4. Rule engine coverage:
   - Offline short-link resolution (benign target & phishing target)
   - Unknown short-link -> manual_review: True, never LOW
   - IPv4 & IPv6 host detection (benign HTTPS IP vs suspicious IP+HTTP+port+credentials)
   - Indian brand impersonation (exact domain abuse, subdomain abuse, typosquatting, homoglyph)
   - Legitimate Indian brand official domains never falsely flagged
   - Structural signals (`@` userinfo, punycode, suspicious TLD, excessive subdomains, credentials)
5. Full synthetic fixture suite from sample_data/module_b/url_fixtures.json.
6. Local inference performance (< 1 second per URL).
7. Reproducible training pipeline sanity check on a small synthetic UCI-shaped CSV.
8. Real artifact eval_report.json integrity & quality target checks (when trained artifacts exist).
"""

from __future__ import annotations

import json
import socket
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from module_b.rule_engine import (
    OFFLINE_TLD_EXTRACTOR,
    detect_ip_host,
    evaluate_url_rules,
    parse_and_validate_url,
)
from module_b.train_model import train_pipeline
from module_b.url_analyzer import analyze_url
from module_b.url_normalizer import ML_URL_NORMALIZATION_NAME, normalize_url_for_ml, refang_url

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_PATH = REPO_ROOT / "sample_data" / "module_b" / "url_fixtures.json"
ARTIFACTS_DIR = REPO_ROOT / "module_b" / "artifacts"
EVAL_REPORT_PATH = ARTIFACTS_DIR / "eval_report.json"

REQUIRED_CONTRACT_KEYS = {
    "email_id",
    "user_id",
    "url",
    "ml_probability",
    "rule_score",
    "final_score",
    "risk_level",
    "reasons",
}

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _load_fixtures() -> list[dict[str, Any]]:
    with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _artifacts_present() -> bool:
    return (ARTIFACTS_DIR / "vectorizer.joblib").exists() and (
        ARTIFACTS_DIR / "model.joblib"
    ).exists()


@pytest.fixture
def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any code attempts outbound network or DNS access."""

    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"Outbound network/DNS access forbidden in Module B: {args!r}")

    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(socket.socket, "connect", _forbid)


def _assert_valid_iso_utc(ts: str) -> None:
    assert isinstance(ts, str) and ts.endswith("Z"), f"Expected UTC ISO 8601 ending in 'Z', got {ts!r}"
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None


class TestURLNormalizer:
    @pytest.mark.parametrize(
        "raw_url, expected",
        [
            ("  https://www.Example.COM/Path/To/Page?Foo=Bar#Top  ", "example.com/Path/To/Page?Foo=Bar#Top"),
            ("http://www.sbi-kyc-update.xyz/login?verify=pan", "sbi-kyc-update.xyz/login?verify=pan"),
            ("HTTPS://DOCS.PYTHON.ORG/3/library/ipaddress.html", "docs.python.org/3/library/ipaddress.html"),
            ("http://[2001:DB8::BAD]:8443/Account/KYC", "[2001:db8::bad]:8443/Account/KYC"),
            ("https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=50000", "rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=50000"),
            ("https://www.hdfcbank.com@EVIL.tk/Auth/Login", "hdfcbank.com@evil.tk/Auth/Login"),
            ("   ", ""),
            ("", ""),
        ],
    )
    def test_normalize_url_for_ml(self, raw_url: str, expected: str) -> None:
        assert normalize_url_for_ml(raw_url) == expected

    def test_rule_engine_still_sees_unstripped_http_scheme(self, block_network: None) -> None:
        res = evaluate_url_rules("http://www.example.com/login")
        assert res.signals["unencrypted_http"] is True
        assert any("HTTP" in r for r in res.reasons)

    @pytest.mark.parametrize(
        "defanged, expected",
        [
            ("hxxps://sbi-kyc[.]xyz/login", "https://sbi-kyc.xyz/login"),
            ("HXXP://evil(.)example[:]8080/auth", "http://evil.example:8080/auth"),
            ("https://normal.example/path", "https://normal.example/path"),
            ("", ""),
        ],
    )
    def test_refang_url(self, defanged: str, expected: str) -> None:
        assert refang_url(defanged) == expected


class TestOfflineAndValidation:
    def test_tldextract_configured_strictly_offline(self, block_network: None) -> None:
        assert OFFLINE_TLD_EXTRACTOR.suffix_list_urls == ()
        ext = OFFLINE_TLD_EXTRACTOR("https://retail.onlinesbi.sbi/retail/login.htm")
        assert ext.top_domain_under_public_suffix == "onlinesbi.sbi"

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   \t\n ",
            "http://",
            "https://",
            "chrome://settings",
            "  chrome://settings  ",
            "chrome-extension://abcdef123456/popup.html",
            "about:blank",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com/file",
            "not a valid url",
            "https://example.com:99999/badport",
            "https://bad..domain.com/path",
            None,
        ],
    )
    def test_malformed_urls_return_controlled_error(self, block_network: None, bad_url: Any) -> None:
        result = analyze_url(bad_url, email_id="ERR001", user_id="User@Example.COM")
        assert REQUIRED_CONTRACT_KEYS.issubset(result.keys())
        assert result["email_id"] == "ERR001"
        assert result["user_id"] == "user@example.com"
        assert result["ml_probability"] is None
        assert result["rule_score"] is None
        assert result["final_score"] is None
        assert result["risk_level"] is None
        assert result["manual_review"] is True
        assert result["error"] is not None
        assert isinstance(result["reasons"], list) and len(result["reasons"]) >= 1
        _assert_valid_iso_utc(result["timestamp"])

    def test_works_from_arbitrary_working_directory(
        self, block_network: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.chdir(tmp_path)
        res = evaluate_url_rules("https://retail.onlinesbi.sbi/retail/login.htm")
        assert res.signals["is_official_brand_domain"] is True
        if _artifacts_present():
            out = analyze_url(
                "https://chatgpt.com/c/6789abcd-1234-5678-90ab-cdef12345678?model=gpt-4o",
                email_id="CWD001",
                user_id="user@example.com",
            )
            assert out["error"] is None
            assert out["risk_level"] == "LOW"

    def test_missing_model_artifact_returns_none_ml_probability(
        self, block_network: None, tmp_path: Path
    ) -> None:
        empty_dir = tmp_path / "no_artifacts"
        empty_dir.mkdir()
        result = analyze_url(
            "http://sbi-kyc-update.xyz/login?verify=1",
            email_id="MISS001",
            user_id="Asha@Example.COM",
            artifacts_dir=empty_dir,
        )
        assert REQUIRED_CONTRACT_KEYS.issubset(result.keys())
        assert result["email_id"] == "MISS001"
        assert result["user_id"] == "asha@example.com"
        assert result["ml_probability"] is None
        assert result["final_score"] is None
        assert result["risk_level"] is None
        assert isinstance(result["rule_score"], int) and result["rule_score"] >= 70
        assert result["manual_review"] is True
        assert "missing_model_artifact" in str(result["error"])
        assert any("model artifact" in r.lower() for r in result["reasons"])
        _assert_valid_iso_utc(result["timestamp"])


class TestRuleEngine:
    def test_ip_host_detection_ipv4_and_ipv6(self) -> None:
        assert detect_ip_host("192.0.2.10") == (True, 4, "192.0.2.10")
        assert detect_ip_host("2001:db8::1") == (True, 6, "2001:db8::1")
        assert detect_ip_host("[2001:db8::1]") == (True, 6, "2001:db8::1")
        assert detect_ip_host("example.com") == (False, None, None)

    def test_benign_vs_suspicious_ipv4(self, block_network: None) -> None:
        benign = evaluate_url_rules("https://192.0.2.10/status")
        suspicious = evaluate_url_rules("http://198.51.100.42:8080/secure/login/verify-password")
        assert benign.signals["is_ip_host"] is True
        assert suspicious.signals["is_ip_host"] is True
        assert benign.rule_score < 50
        assert suspicious.rule_score >= 80
        assert suspicious.rule_score > benign.rule_score

    def test_benign_vs_suspicious_ipv6(self, block_network: None) -> None:
        benign = evaluate_url_rules("https://[2001:db8::1]/health")
        suspicious = evaluate_url_rules("http://[2001:db8::bad]:8443/account/kyc/login")
        assert benign.signals["ip_version"] == 6
        assert suspicious.signals["ip_version"] == 6
        assert benign.rule_score < 50
        assert suspicious.rule_score >= 80

    @pytest.mark.parametrize(
        "official_url",
        [
            "https://retail.onlinesbi.sbi/retail/login.htm",
            "https://www.hdfcbank.com/personal/ways-to-bank/online-banking/netbanking",
            "https://eportal.incometax.gov.in/iec/foservices/",
            "https://www.irctc.co.in/nget/train-search",
            "https://www.npci.org.in/what-we-do/upi/product-overview",
            "https://www.paytm.com/",
            "https://www.phonepe.com/",
            "https://www.gst.gov.in/",
        ],
    )
    def test_official_indian_brand_domains_not_flagged_as_impersonation(
        self, block_network: None, official_url: str
    ) -> None:
        res = evaluate_url_rules(official_url)
        assert res.signals["is_official_brand_domain"] is True
        assert res.signals["brand_impersonation"] is False
        assert res.rule_score <= 20

    def test_no_naive_substring_false_positive_for_short_brands(self, block_network: None) -> None:
        # 'taxis.com' contains 'axis', 'wasabi.com' contains 'sbi' — must NOT trigger!
        for url in (
            "https://www.taxis.com/booking",
            "https://www.wasabi.com/menu",
            "https://www.pnpm.io/installation",
            "https://www.bank-alert.com/status",
        ):
            res = evaluate_url_rules(url)
            assert res.signals["brand_impersonation"] is False, f"False positive on {url}: {res.reasons}"

    def test_rbi_bank_in_suffix_recognized_as_official(self, block_network: None) -> None:
        res = evaluate_url_rules("https://retail.sbi.bank.in/login")
        assert res.signals["registered_domain"] == "sbi.bank.in"
        assert res.signals["is_official_brand_domain"] is True
        assert res.signals["brand_impersonation"] is False

    @pytest.mark.parametrize(
        "lookalike_url",
        [
            "http://sbi-kyc-update.xyz/login?verify=pan",
            "http://hdfcbank.verify-login.example/secure/password",
            "https://www.hdffcbank.com/kyc/update",
            "https://ic1cibank-secure.top/account/verify",
            "https://incometax-gov-refund.info/portal/claim-tax",
            "https://paytm-kyc.click/wallet/login",
            "https://www.hdfcbank.com@evil-collector.tk/auth/login",
        ],
    )
    def test_indian_brand_impersonation_detected(
        self, block_network: None, lookalike_url: str
    ) -> None:
        res = evaluate_url_rules(lookalike_url)
        assert res.signals["brand_impersonation"] is True or res.signals["has_at_symbol"] is True
        assert res.rule_score >= 50
        assert len(res.reasons) >= 1

    def test_known_shortlink_resolves_locally(self, block_network: None) -> None:
        phish = evaluate_url_rules("https://bit.ly/qr-demo-sbi-kyc")
        assert phish.is_shortlink is True
        assert phish.shortlink_status == "resolved"
        assert phish.resolved_url == "http://sbi-kyc-update.xyz/login?verify=account"
        assert phish.manual_review is False
        assert phish.rule_score >= 80

        benign = evaluate_url_rules("https://bit.ly/qr-demo-gov-portal")
        assert benign.is_shortlink is True
        assert benign.shortlink_status == "resolved"
        assert benign.resolved_url == "https://www.incometax.gov.in/iec/foportal/"
        assert benign.manual_review is False
        assert benign.rule_score <= 15

    def test_unknown_shortlink_flagged_for_manual_review(self, block_network: None) -> None:
        res = evaluate_url_rules("https://bit.ly/unmapped-mystery-qr-999")
        assert res.is_shortlink is True
        assert res.shortlink_status == "unknown"
        assert res.resolved_url is None
        assert res.manual_review is True
        assert res.rule_score >= 50
        assert any("manual review" in r.lower() for r in res.reasons)

    def test_at_symbol_punycode_and_excessive_subdomains(self, block_network: None) -> None:
        at_res = evaluate_url_rules("https://trusted.example@evil.tk/login")
        assert at_res.signals["has_at_symbol"] is True
        assert at_res.rule_score >= 50

        puny_res = evaluate_url_rules("https://xn--pypal-4ve.com/login/verify")
        assert puny_res.signals["has_punycode"] is True
        assert puny_res.rule_score >= 40

        sub_res = evaluate_url_rules(
            "http://a.b.c.d.verify-login.xyz/reset-password?token=1234567890"
        )
        assert sub_res.signals["excessive_subdomains"] is True
        assert sub_res.rule_score >= 80

    def test_parse_url_rejects_control_chars_and_spaces(self) -> None:
        ok, _, _, err = parse_and_validate_url("https://example.com/a\nb")
        assert ok is False and err is not None
        ok2, _, _, err2 = parse_and_validate_url("https://example.com/has space")
        assert ok2 is False and err2 is not None

    def test_hyphen_scoping_ignores_path_uuid_and_counts_hostname(
        self, block_network: None
    ) -> None:
        uuid_url = "https://chatgpt.com/c/6789abcd-1234-5678-90ab-cdef12345678?model=gpt-4o"
        uuid_res = evaluate_url_rules(uuid_url)
        assert uuid_res.signals["hyphen_count"] == 0
        assert uuid_res.rule_score == 0

        host_res = evaluate_url_rules("https://a-b.c-d.example.com/home")
        assert host_res.signals["hyphen_count"] == 2
        assert host_res.rule_score >= 10

    def test_clean_https_length_and_path_keyword_softening(
        self, block_network: None
    ) -> None:
        long_clean = (
            "https://example.org/docs/guide/getting-started/overview/"
            "reference/sections/part-one?utm_source=portal"
        )
        assert len(long_clean) >= 90
        clean_res = evaluate_url_rules(long_clean)
        assert clean_res.rule_score == 0

        path_kw_res = evaluate_url_rules(
            "https://example.org/help/security/login?ref=docs"
        )
        assert path_kw_res.signals["host_credential_keywords"] == []
        assert path_kw_res.rule_score <= 5

        host_kw_res = evaluate_url_rules(
            "https://login-verify.example.org/account"
        )
        assert "login" in host_kw_res.signals["host_credential_keywords"]
        assert host_kw_res.rule_score == 18

    def test_trusted_global_domain_exact_match_only(self, block_network: None) -> None:
        ok = evaluate_url_rules(
            "https://chatgpt.com/c/6789abcd-1234-5678-90ab-cdef12345678?model=gpt-4o"
        )
        assert ok.signals["is_trusted_global_domain"] is True

        for spoof in (
            "https://chatgpt-login-verify.xyz/auth",
            "https://openai-account-update.com/login",
            "https://chatgpt.com.evil.xyz/auth",
            "https://notchatgpt.com/login",
        ):
            res = evaluate_url_rules(spoof)
            assert res.signals["is_trusted_global_domain"] is False, spoof

    def test_open_redirect_disables_official_domain_cap(self, block_network: None) -> None:
        benign = evaluate_url_rules(
            "https://retail.onlinesbi.sbi/retail/login.htm?utm_source=portal&redirect=dashboard_summary_view"
        )
        assert benign.signals["has_open_redirect"] is False
        assert benign.rule_score <= 10

        attack = evaluate_url_rules(
            "https://retail.onlinesbi.sbi/retail/login.htm?redirect=https://evil.xyz/steal"
        )
        assert attack.signals["has_open_redirect"] is True
        assert attack.rule_score >= 40


class TestTrainingPipeline:
    def test_train_pipeline_leak_free_and_label_convention(
        self, block_network: None, tmp_path: Path
    ) -> None:
        """Verify train_pipeline drops extra columns, handles PhiUSIIL label=0 phishing, and has 0 domain overlap."""
        rows = []
        # UCI PhiUSIIL convention: 0 = phishing, 1 = legitimate
        for i in range(40):
            rows.append(
                {
                    "FILENAME": f"phish_{i}.txt",
                    "URL": f"http://secure-kyc-login-{i}.xyz/verify/password?id={i}",
                    "URLLength": 55,
                    "Domain": f"secure-kyc-login-{i}.xyz",
                    "label": 0,
                }
            )
            rows.append(
                {
                    "FILENAME": f"legit_{i}.txt",
                    "URL": f"https://www.company{i}.org/about/team",
                    "URLLength": 35,
                    "Domain": f"company{i}.org",
                    "label": 1,
                }
            )
        # Add exact duplicate to confirm deduplication
        rows.append(rows[0].copy())
        # Add conflicting label duplicate to confirm removal
        conflict = rows[1].copy()
        conflict["label"] = 0
        rows.append(conflict)

        csv_path = tmp_path / "synthetic_phiusiil.csv"
        out_dir = tmp_path / "artifacts"
        pd.DataFrame(rows).to_csv(csv_path, index=False)

        report = train_pipeline(
            data_path=csv_path,
            output_dir=out_dir,
            test_size=0.25,
            seed=42,
            phishing_label_arg="auto",
        )

        assert (out_dir / "vectorizer.joblib").exists()
        assert (out_dir / "model.joblib").exists()
        assert (out_dir / "eval_report.json").exists()
        assert report["dataset"]["used_columns"] == ["URL", "label"]
        assert report["dataset"]["dropped_columns_count"] == 3
        assert report["dataset"]["exact_duplicates_removed"] == 1
        assert report["dataset"]["conflicting_label_rows_removed"] == 2
        assert report["label_convention"]["raw_phishing_label"] == 0
        assert report["split"]["domain_overlap_count"] == 0
        assert report["split"]["normalized_url_overlap_count"] == 0
        assert report["model"]["ml_url_normalization"] == ML_URL_NORMALIZATION_NAME
        assert report["metrics"]["f1"] >= 0.90

        # Ensure analyzer loads newly trained artifacts and predicts P(phishing) properly
        phish_res = analyze_url(
            "http://account-verify-kyc.xyz/login/password",
            email_id="SYN01",
            user_id="Test@Example.COM",
            artifacts_dir=out_dir,
        )
        legit_res = analyze_url(
            "https://www.university.org/research/papers",
            email_id="SYN02",
            user_id="test@example.com",
            artifacts_dir=out_dir,
        )
        assert phish_res["ml_probability"] > legit_res["ml_probability"]
        assert phish_res["ml_probability"] > 0.5
        assert legit_res["ml_probability"] < 0.5


@pytest.mark.skipif(
    not _artifacts_present(),
    reason="Trained model artifacts not yet generated in module_b/artifacts/",
)
class TestAnalyzerWithTrainedArtifacts:
    def test_fixtures_end_to_end_offline(self, block_network: None) -> None:
        fixtures = _load_fixtures()
        assert len(fixtures) >= 20
        for fx in fixtures:
            result = analyze_url(
                fx["url"],
                email_id=fx["email_id"],
                user_id=fx["user_id"],
            )
            assert REQUIRED_CONTRACT_KEYS.issubset(result.keys()), fx["id"]
            assert result["email_id"] == fx["email_id"], fx["id"]
            assert result["user_id"] == fx["user_id"].strip().lower(), fx["id"]
            _assert_valid_iso_utc(result["timestamp"])

            if fx.get("expected_error"):
                assert result["error"] is not None, fx["id"]
                assert result["ml_probability"] is None, fx["id"]
                assert result["final_score"] is None, fx["id"]
                continue

            assert result["error"] is None, fx["id"]
            assert 0.0 <= result["ml_probability"] <= 1.0, fx["id"]
            assert 0 <= result["rule_score"] <= 100, fx["id"]
            assert 0.0 <= result["final_score"] <= 1.0, fx["id"]
            assert result["risk_level"] in RISK_ORDER, fx["id"]
            assert isinstance(result["reasons"], list) and len(result["reasons"]) >= 1, fx["id"]

            if "expected_risk_level" in fx:
                assert result["risk_level"] == fx["expected_risk_level"], (
                    f"{fx['id']}: got {result}"
                )
            if "expected_risk_level_max" in fx:
                assert RISK_ORDER[result["risk_level"]] <= RISK_ORDER[fx["expected_risk_level_max"]], (
                    f"{fx['id']}: got {result}"
                )
            if "expected_risk_level_min" in fx:
                assert RISK_ORDER[result["risk_level"]] >= RISK_ORDER[fx["expected_risk_level_min"]], (
                    f"{fx['id']}: got {result}"
                )
            if "expected_rule_score_max" in fx:
                assert result["rule_score"] <= fx["expected_rule_score_max"], (
                    f"{fx['id']}: got {result}"
                )
            if "expected_manual_review" in fx:
                assert result["manual_review"] is fx["expected_manual_review"], (
                    f"{fx['id']}: got {result}"
                )
            if "expected_resolved_url" in fx:
                assert result["resolved_url"] == fx["expected_resolved_url"], (
                    f"{fx['id']}: got {result}"
                )

    def test_inference_latency_under_one_second(self, block_network: None) -> None:
        # Warmup load once, then measure per-URL inference latency
        _ = analyze_url("https://www.wikipedia.org/wiki/QR_code", email_id="WARM", user_id="a@b.com")
        sample_urls = [
            "https://www.hdfcbank.com/personal",
            "http://sbi-kyc-update.xyz/login?verify=pan",
            "https://bit.ly/qr-demo-sbi-kyc",
            "http://[2001:db8::bad]:8443/account/kyc/login",
            "https://bit.ly/unmapped-mystery-qr-999",
        ]
        for url in sample_urls:
            t0 = time.perf_counter()
            result = analyze_url(url, email_id="PERF", user_id="perf@example.com")
            elapsed = time.perf_counter() - t0
            assert result["error"] is None
            assert elapsed < 1.0, f"Latency {elapsed:.3f}s exceeded 1.0s for {url}"

    def test_hard_negative_deep_path_never_high(self, block_network: None) -> None:
        fixtures = [fx for fx in _load_fixtures() if fx.get("category") == "hard_negative_deep_path"]
        assert len(fixtures) >= 15
        high_hits = []
        print("\nHard-negative deep-path summary:")
        for fx in fixtures:
            res = analyze_url(fx["url"], email_id=fx["email_id"], user_id=fx["user_id"])
            assert res["error"] is None, fx["id"]
            assert res["risk_level"] in RISK_ORDER, fx["id"]
            print(
                f"  {fx['id']}: ml={res['ml_probability']:.4f} rule={res['rule_score']:3d} "
                f"final={res['final_score']:.4f} risk={res['risk_level']:6s} {fx['url']}"
            )
            if res["risk_level"] == "HIGH":
                high_hits.append((fx["id"], fx["url"], res))
        assert not high_hits, f"Hard-negative benign URLs falsely classified HIGH: {high_hits}"

    def test_eval_report_meets_team_targets(self) -> None:
        assert EVAL_REPORT_PATH.exists()
        with EVAL_REPORT_PATH.open("r", encoding="utf-8") as fh:
            report = json.load(fh)

        assert report["dataset"]["used_columns"] == ["URL", "label"]
        assert report["split"]["domain_overlap_count"] == 0
        assert report["split"]["normalized_url_overlap_count"] == 0
        assert report["model"]["ml_url_normalization"] == ML_URL_NORMALIZATION_NAME
        # Verify merged training corpus eliminates PhiUSIIL's zero-slash benign bias
        assert report["dataset"]["merged_has_slash_rate"]["legitimate_0"] > 0.25
        metrics = report["metrics"]
        # Stage 4 (PhiUSIIL + malicious_phish.csv + ealvaradob urls.json):
        # 1.02M unique normalized URLs across 484k+ domains, zero overlap, zero shortcut.
        assert metrics["roc_auc"] >= 0.94
        assert metrics["pr_auc"] >= 0.92
        assert metrics["accuracy"] >= 0.87
        assert metrics["precision"] >= 0.85
        assert metrics["recall"] >= 0.85
        assert metrics["f1"] >= 0.85
        assert metrics["fpr"] <= 0.15
        assert "confusion_matrix" in metrics
        assert "fpr" in metrics
        assert "roc_auc" in metrics

    def test_false_positive_fixes_and_guardrail_regressions(
        self, block_network: None
    ) -> None:
        # 1. Long ChatGPT UUID URL scores LOW (trusted domain guardrail, rule_score == 0)
        chatgpt = analyze_url(
            "https://chatgpt.com/c/6789abcd-1234-5678-90ab-cdef12345678?model=gpt-4o",
            email_id="FP-001",
            user_id="user@example.com",
        )
        assert chatgpt["error"] is None
        assert chatgpt["rule_score"] == 0
        assert chatgpt["risk_level"] == "LOW"
        assert any("trusted_domains.json" in r for r in chatgpt["reasons"])

        # 2. MyGov campaign URL scores LOW
        mygov = analyze_url(
            "https://www.mygov.in/campaigns/cyber-swachhta-kendra/",
            email_id="FP-002",
            user_id="user@example.com",
        )
        assert mygov["error"] is None
        assert mygov["rule_score"] == 0
        assert mygov["risk_level"] == "LOW"

        # 3. Official Indian bank long /login URL hits Guardrail B and stays LOW
        sbi = analyze_url(
            "https://retail.onlinesbi.sbi/retail/login.htm?utm_source=portal&redirect=dashboard_summary_view",
            email_id="FP-003",
            user_id="user@example.com",
        )
        assert sbi["error"] is None
        assert sbi["rule_score"] <= 10
        assert sbi["risk_level"] == "LOW"
        assert any("brand_list.json" in r for r in sbi["reasons"])

        # 4. Official Indian bank with external open redirect MUST escalate to HIGH
        sbi_redirect = analyze_url(
            "https://retail.onlinesbi.sbi/retail/login.htm?redirect=https://evil.xyz/steal",
            email_id="FP-004",
            user_id="user@example.com",
        )
        assert sbi_redirect["error"] is None
        assert sbi_redirect["risk_level"] == "HIGH"

        # 5. Global & Indian lookalikes still escalate
        chatgpt_lookalike = analyze_url(
            "https://chatgpt-login-verify.xyz/auth",
            email_id="ATK-001",
            user_id="user@example.com",
        )
        assert chatgpt_lookalike["risk_level"] == "HIGH"

        hdfc_lookalike = analyze_url(
            "https://www.hdffcbank.com/kyc/update",
            email_id="ATK-002",
            user_id="user@example.com",
        )
        assert hdfc_lookalike["risk_level"] == "HIGH"

        openai_lookalike = analyze_url(
            "https://openai-account-update.com/login",
            email_id="ATK-003",
            user_id="user@example.com",
        )
        assert RISK_ORDER[openai_lookalike["risk_level"]] >= RISK_ORDER["MEDIUM"]
        assert not any("trusted_domains.json" in r for r in openai_lookalike["reasons"])

    def test_pure_ml_medium_calibration_with_zero_rule_score(
        self, block_network: None, tmp_path: Path
    ) -> None:
        from unittest.mock import MagicMock

        import numpy as np

        from module_b.url_analyzer import URLAnalyzer

        # Create dummy artifact files so existence check passes
        art_dir = tmp_path / "art"
        art_dir.mkdir()
        (art_dir / "vectorizer.joblib").write_bytes(b"")
        (art_dir / "model.joblib").write_bytes(b"")

        analyzer = URLAnalyzer(artifacts_dir=art_dir)
        fake_vec = MagicMock()
        fake_vec.transform.return_value = np.zeros((1, 1))
        fake_model = MagicMock()
        fake_model.coef_ = np.zeros((1, 1))
        analyzer._vectorizer = fake_vec
        analyzer._model = fake_model
        analyzer._loaded = True
        analyzer._load_error = None

        # Moderate pure-ML probability (0.72 -> final 0.396) with rule_score == 0 -> kept LOW
        fake_model.predict_proba.return_value = np.array([[0.28, 0.72]])
        low_res = analyzer.analyze(
            "https://unseenportal.example/docs/page",
            email_id="CAL-001",
            user_id="user@example.com",
        )
        assert low_res["rule_score"] == 0
        assert low_res["ml_probability"] == 0.72
        assert low_res["risk_level"] == "LOW"
        assert any("PURE_ML" in r or "calibration" in r for r in low_res["reasons"])

        # High pure-ML probability (0.90 -> final 0.495) with rule_score == 0 -> MEDIUM
        fake_model.predict_proba.return_value = np.array([[0.10, 0.90]])
        med_res = analyzer.analyze(
            "https://unseenportal.example/docs/page",
            email_id="CAL-002",
            user_id="user@example.com",
        )
        assert med_res["rule_score"] == 0
        assert med_res["ml_probability"] == 0.90
        assert med_res["risk_level"] == "MEDIUM"
