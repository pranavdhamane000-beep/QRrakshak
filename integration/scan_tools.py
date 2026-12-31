"""Local file adapters for the operator workspace."""

import csv
from io import BytesIO, StringIO
from pathlib import Path

from PIL import Image

from module_a.module_a import MAX_EMAIL_BYTES, decode_qr, parse_upi


def read_logins(text: str) -> list[dict]:
    reader = csv.DictReader(StringIO(text.lstrip("\ufeff")), strict=True)
    reader.fieldnames = [(name or "").strip() for name in reader.fieldnames or []]
    required = {"user_id", "timestamp"}
    if not required.issubset(reader.fieldnames):
        raise ValueError("CSV files must include user_id and timestamp columns.")
    if len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("CSV column names must be unique.")
    rows = []
    for row in reader:
        if None in row or None in row.values() or not row["user_id"].strip():
            raise ValueError(f"Check the column count and user_id on line {reader.line_num}.")
        rows.append(row)
    if not rows:
        raise ValueError("The CSV contains no login records.")
    return rows


def qr_result(text: str, service) -> dict:
    if text.lower().startswith(("http://", "https://")):
        result = service.analyze_url(text)
        return {"kind": "URL", "payload": text, "analysis": result,
                "risk_level": result["risk_level"], "manual_review": result["manual_review"]}
    if text.lower().startswith("upi:"):
        upi = parse_upi(text)
        return {"kind": "UPI", "payload": text, "upi": upi, "risk_level": "MEDIUM",
                "manual_review": not upi["valid"]}
    return {"kind": "Text", "payload": text, "risk_level": None, "manual_review": True}


def scan_image(raw: bytes, service) -> list[dict]:
    if len(raw) > MAX_EMAIL_BYTES:
        raise ValueError("Images must be 10 MB or smaller.")
    try:
        with Image.open(BytesIO(raw), formats=["PNG", "JPEG", "WEBP"]) as image:
            if image.width * image.height > 12_000_000:
                raise ValueError("Choose an image under 12 megapixels.")
            codes = decode_qr(image.convert("RGB"))
    except (OSError, Image.DecompressionBombError) as exc:
        raise ValueError("Choose a readable PNG, JPEG or WebP image.") from exc
    if not codes:
        raise ValueError("No readable QR code found. Try a sharper image with the full code visible.")
    return [qr_result(text, service) for text in dict.fromkeys(codes)]


def example_scans(service) -> list[dict]:
    """Analyze bundled inputs without putting examples in the user's database."""
    samples = Path(__file__).resolve().parents[1] / "module_a" / "samples"
    payment = service.analyze_email_file(samples / "05_upi_refund.eml")
    return [
        {"type": "URL", "result": service.analyze_url("http://sbi-kyc-update.xyz/login?verify=pan")},
        {"type": "Email", "result": service.analyze_email_file(samples / "09_safe_link.eml")},
        {"type": "QR code", "result": qr_result(payment["email"]["qr_payloads"][0], service)},
        {"type": "Email", "result": service.analyze_email_file(samples / "07_link_mismatch.eml")},
        {"type": "URL", "result": service.analyze_url("https://www.python.org/")},
    ]
