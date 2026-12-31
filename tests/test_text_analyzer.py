"""Unit tests for QRakshak Module B offline message-text phishing scorer."""

from __future__ import annotations

import socket
import time
from pathlib import Path
from typing import Any

import pytest

from module_b import analyze_message_text

REQUIRED_TEXT_KEYS = {
    "email_id",
    "user_id",
    "text_score",
    "final_score",
    "risk_level",
    "triggered_categories",
    "reasons",
}


@pytest.fixture
def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any code attempts outbound network or DNS access."""

    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"Outbound network/DNS access forbidden: {args!r}")

    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(socket.socket, "connect", _forbid)


def test_linkless_phishing_email_scores_high(block_network: None) -> None:
    res = analyze_message_text(
        subject="URGENT: Final warning — SBI account suspended",
        body=(
            "Your SBI account is on hold due to incomplete KYC. "
            "Share your OTP immediately within 30 minutes to avoid suspension."
        ),
        sender="SBI Security Team <alert@sbi-verify-help.xyz>",
        auth_results="spf=fail; dmarc=fail",
        email_id="TXT-001",
        user_id="Asha@Example.COM",
    )
    assert REQUIRED_TEXT_KEYS.issubset(res.keys())
    assert res["email_id"] == "TXT-001"
    assert res["user_id"] == "asha@example.com"
    assert res["risk_level"] == "HIGH"
    assert res["text_score"] >= 70
    assert res["final_score"] == round(res["text_score"] / 100.0, 4)
    assert "urgency_coercion" in res["triggered_categories"]
    assert "credential_financial_lure" in res["triggered_categories"]
    assert "sender_brand_auth" in res["triggered_categories"]
    assert any("sender-brand mismatch" in r for r in res["reasons"])
    assert any("spf=fail" in r for r in res["reasons"])


def test_upi_refund_qr_lure_scores_medium_or_high(block_network: None) -> None:
    res = analyze_message_text(
        subject="Action required: Refund ready",
        body=(
            "Scan the attached QR code on your mobile device to complete "
            "your refund and enter your UPI PIN within 24 hours."
        ),
        sender="Rewards Desk <help@instant-refunds.example>",
        email_id="TXT-002",
        user_id="rohit@example.com",
    )
    assert res["risk_level"] in ("MEDIUM", "HIGH")
    assert res["text_score"] >= 70
    assert "urgency_coercion" in res["triggered_categories"]
    assert "credential_financial_lure" in res["triggered_categories"]
    assert "qr_attachment_lure" in res["triggered_categories"]


def test_sample_05_upi_refund_style_scores_high(block_network: None) -> None:
    res = analyze_message_text(
        subject="Refund ready",
        body="Scan to receive your refund.",
        sender="SBI Support <help@sbi-kyc-update.example>",
        email_id="05_upi_refund",
        user_id="asha@demo.example",
    )
    assert res["risk_level"] == "HIGH"
    assert "credential_financial_lure" in res["triggered_categories"]
    assert "qr_attachment_lure" in res["triggered_categories"]
    assert "sender_brand_auth" in res["triggered_categories"]


@pytest.mark.parametrize(
    "subject, body, sender",
    [
        ("Weekly sync", "Please review the attached invoice before Friday.", "accounts@company.example"),
        ("Calendar invite", "Update your calendar for the quarterly planning call.", "manager@company.example"),
        ("Exam timetable", "The exam timetable is on the notice board.", "College Office <office@college.example>"),
        ("Book fair", "Scan the QR for event details.", "College Office <office@college.example>"),
        ("Fest passes", "Scan the QR for each day.", "College Office <office@college.example>"),
        ("Urgent reminder", "Please share the slide deck before noon.", "lead@company.example"),
    ],
)
def test_safe_workplace_and_single_category_emails_score_low(
    block_network: None,
    subject: str,
    body: str,
    sender: str,
) -> None:
    res = analyze_message_text(subject=subject, body=body, sender=sender, email_id="SAFE", user_id="u@example.com")
    assert res["risk_level"] == "LOW"
    assert res["text_score"] <= 25
    assert res["final_score"] <= 0.25


def test_official_brand_sender_does_not_trigger_mismatch(block_network: None) -> None:
    res = analyze_message_text(
        subject="Your monthly SBI statement",
        body="Thank you for banking with SBI. Visit our official portal if needed.",
        sender="State Bank of India <alerts@sbi.co.in>",
        auth_results="spf=pass; dmarc=pass",
        email_id="OFF-001",
        user_id="user@example.com",
    )
    assert "sender_brand_auth" not in res["triggered_categories"]
    assert res["risk_level"] == "LOW"


def test_empty_subject_and_body_returns_controlled_low(block_network: None) -> None:
    for subj, body in (("", ""), ("   \n\t ", "  ")):
        res = analyze_message_text(
            subject=subj,
            body=body,
            email_id="EMP-001",
            user_id="User@Example.COM",
        )
        assert REQUIRED_TEXT_KEYS.issubset(res.keys())
        assert res["email_id"] == "EMP-001"
        assert res["user_id"] == "user@example.com"
        assert res["text_score"] == 0
        assert res["final_score"] == 0.0
        assert res["risk_level"] == "LOW"
        assert res["triggered_categories"] == []
        assert res["reasons"] == ["empty_message_text"]


def test_html_body_stripping_and_brand_loading_from_other_cwd(
    block_network: None,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    res = analyze_message_text(
        subject="<b>Action Required</b>",
        body=(
            "<html><body><script>var x=1;</script>"
            "<p>Your <strong>HDFC</strong> account is <em>suspended</em>. "
            "Verify your account &amp; enter your OTP immediately.</p></body></html>"
        ),
        sender="HDFC Help <no-reply@hdfc-alerts.xyz>",
        email_id="HTML-001",
        user_id="user@example.com",
    )
    assert res["risk_level"] == "HIGH"
    assert "sender_brand_auth" in res["triggered_categories"]


def test_no_naive_short_brand_substring_mismatch(block_network: None) -> None:
    res = analyze_message_text(
        subject="Dinner plans",
        body="Let's get wasabi sushi and take taxis downtown.",
        sender="Friend <friend@example.com>",
    )
    assert "sender_brand_auth" not in res["triggered_categories"]
    assert res["risk_level"] == "LOW"


def test_warm_latency_under_5ms(block_network: None) -> None:
    # Warm cache once
    _ = analyze_message_text(
        subject="Warmup",
        body="SBI KYC update urgent",
        sender="alerts@evil.example",
    )
    iterations = 50
    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = analyze_message_text(
            subject="URGENT: Final warning — SBI KYC suspended",
            body="Scan the attached QR and enter your UPI PIN within 30 minutes to avoid suspension.",
            sender="SBI Desk <help@sbi-kyc.xyz>",
            auth_results="spf=fail; dmarc=fail",
        )
    avg_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
    assert avg_ms < 5.0, f"Average latency {avg_ms:.3f} ms exceeded 5 ms target"
