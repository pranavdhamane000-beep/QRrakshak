"""Run from the project root:  python -m pytest --disable-socket
--disable-socket makes a test fail if any code tries to use the internet.
"""
from email.message import EmailMessage

import pymupdf
import pytest

from module_a import MAX_EMAIL_BYTES, make_samples, process_email, process_many

SAMPLES = make_samples.OUT
make_samples.main()


def run(name):
    return process_email((SAMPLES / f"{name}.eml").read_bytes())


def test_qr_link_user_and_time():
    r = run("01_phishing_qr")
    assert r["extracted_urls"] == ["http://qr-go.example/k7"]
    assert r["user_id"] == "asha@demo.example"
    assert r["timestamp"] == "2026-12-29T04:30:00Z"
    assert not r["needs_review"]


def test_qr_inside_pdf_records_page():
    assert run("02_qr_in_pdf")["url_details"][0]["source"] == "qr_pdf_page_2"


def test_html_attachment_is_flagged_and_link_extracted():
    r = run("03_html_attachment")
    reasons = " ".join(r["suspicious_files"][0]["reasons"])
    assert "<script>" in reasons and "password" in reasons and "double" in reasons
    assert "sbi-kyc-update.example" in r["extracted_urls"][0]


def test_js_attachment_is_flagged():
    assert run("04_js_attachment")["suspicious_files"][0]["type"] == "script"


def test_upi_is_not_sent_as_website():
    r = run("05_upi_refund")
    assert r["extracted_urls"] == []
    assert r["upi_details"][0]["vpa"] == "refund.help@okbank"
    assert r["upi_details"][0]["amount"] == "4999.00"


def test_split_qr_needs_review():
    assert run("06_split_qr")["needs_review"]


def test_link_text_kept_for_mismatch_check():
    assert run("07_link_mismatch")["url_details"][0]["shown_text"] == "https://sbi.co.in"


@pytest.mark.parametrize("name", ["08_safe_plain", "09_safe_link", "10_safe_qr", "11_two_qr"])
def test_safe_emails_raise_no_warning(name):
    r = run(name)
    assert not r["needs_review"] and not r["suspicious_files"]


def test_full_stop_not_part_of_link():
    assert run("09_safe_link")["extracted_urls"] == ["https://citylibrary.example/events/book-fair"]


def test_many_files_in_one_email():
    r = run("13_many_files")
    files = {f["file"]: f for f in r["files_checked"]}
    assert len(files) == 7
    assert all(files[f"notice{i}.pdf"]["qr_found"] == 1 for i in (1, 2, 3))
    assert files["qr1.png"]["qr_found"] == 2
    assert len(r["extracted_urls"]) == 6 and len(r["upi_details"]) == 1
    assert {u["file"] for u in r["url_details"]} >= {"notice1.pdf", "notice2.pdf", "notice3.pdf", "page1.html"}
    assert len(r["suspicious_files"]) == 2
    assert r["needs_review"] and "qr2.png" in r["review_reasons"][0]


def test_two_qr_codes():
    assert len(run("11_two_qr")["qr_payloads"]) == 2


def test_missing_date_is_null_not_invented():
    r = run("12_no_date")
    assert r["timestamp"] is None and r["needs_review"]


def test_broken_pdf_does_not_crash():
    m = EmailMessage()
    m["To"], m["Date"] = "asha@demo.example", "Tue, 29 Dec 2026 10:00:00 +0530"
    m.set_content("See attached.")
    m.add_attachment(b"not a real pdf", maintype="application", subtype="pdf", filename="kyc.pdf")
    r = process_email(m.as_bytes())
    assert r["needs_review"] and "kyc.pdf" in r["review_reasons"][0]


def email_with(data, subtype, filename):
    m = EmailMessage()
    m["To"], m["Date"] = "asha@demo.example", "Tue, 29 Dec 2026 10:00:00 +0530"
    m.set_content("See attached.")
    m.add_attachment(data, maintype="application", subtype=subtype, filename=filename)
    return process_email(m.as_bytes())


def test_clickable_link_in_pdf():
    pdf = pymupdf.open()
    pdf.new_page().insert_link({"kind": pymupdf.LINK_URI, "from": pymupdf.Rect(50, 50, 200, 80),
                                "uri": "http://pdf-button.example/login"})
    r = email_with(pdf.tobytes(), "pdf", "offer.pdf")
    assert r["url_details"][0]["source"] == "pdf_link_page_1"


def test_zip_is_sent_for_review_not_ignored():
    assert email_with(b"PK", "zip", "files.zip")["needs_review"]


def test_body_text_and_html_are_returned():
    r = run("07_link_mismatch")
    assert "view this email" in r["body_text"] and "<a href=" in r["body_html"]
    assert run("01_phishing_qr")["body_text"].startswith("Your KYC is pending")


def test_rotated_inverted_and_blurry_qr():
    assert [f["qr_found"] for f in run("14_difficult_qr")["files_checked"]] == [1, 1, 1]


@pytest.mark.parametrize("name", ["15_no_qr_image", "16_pdf_without_qr"])
def test_file_without_qr_is_not_a_warning(name):
    r = run(name)
    assert r["qr_payloads"] == [] and not r["needs_review"]


def test_upi_without_id_is_marked_invalid():
    assert run("18_upi_missing_id")["upi_details"][0]["valid"] is False


def test_broken_email_keeps_what_it_can_read():
    r = run("19_broken_email")
    assert r["extracted_urls"] == ["http://broken.example/x"] and r["needs_review"]


def test_oversized_email_is_rejected():
    with pytest.raises(ValueError, match="10 MB"):
        process_email(b"x" * (MAX_EMAIL_BYTES + 1))


def test_many_emails_skip_duplicate_and_survive_bad_file(tmp_path):
    bad = tmp_path / "bad.eml"
    bad.write_bytes(b"not an email")
    out = process_many([SAMPLES / "01_phishing_qr.eml", SAMPLES / "17_duplicate_of_01.eml", bad])
    assert [f["status"] for f in out["files"]] == ["ok", "duplicate", "error"]
    assert len(out["results"]) == 1


def test_email_already_in_database_is_skipped(monkeypatch):
    known = run("01_phishing_qr")["email_id"]
    monkeypatch.setattr("module_a.module_a.qr_from_image", lambda data: pytest.fail("decoded a known QR"))
    assert process_many([SAMPLES / "01_phishing_qr.eml"], known_ids=[known])["results"] == []


def test_not_an_email():
    with pytest.raises(ValueError):
        process_email(b"this is not an email")


def test_same_email_gets_same_id():
    assert run("01_phishing_qr")["email_id"] == run("01_phishing_qr")["email_id"]
