"""QRakshak - Module A (Member 1: Piyush)

Reads a .eml file and returns one dictionary for Member 2.
It never opens a link and never runs an attachment.

One email:    python module_a.py samples/01_phishing_qr.eml
Many emails:  python module_a.py samples
In code:      from module_a import process_email, process_many
"""
import hashlib
import io
import json
import re
import sys
from datetime import timezone
from email import message_from_bytes, policy
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import cv2
import numpy as np
import pymupdf
import zxingcpp
from bs4 import BeautifulSoup
from PIL import Image, ImageFilter, ImageOps

MAX_EMAIL_BYTES = 10 * 1024 * 1024
MAX_PDF_PAGES = 10

HTML_FILES = {".html", ".htm", ".hta", ".xhtml", ".svg"}
FAKE_ENDINGS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
SCRIPT_FILES = {".js", ".jse", ".vbs", ".vbe", ".wsf", ".ps1", ".bat", ".cmd"}

# What to look for inside HTML and script files: (pattern, simple reason)
SCRIPT_SIGNS = [
    (r"<script\b", "contains a <script> tag"),
    (r"\beval\s*\(", "uses eval() to run hidden text as code"),
    (r"\b(atob|unescape|fromCharCode)\b", "decodes hidden text"),
    (r"\b(window|document)\.location|location\.(href|replace)", "redirects to another page"),
    (r"http-equiv\s*=\s*[\"']?refresh", "redirects automatically"),
    (r"\b(ActiveXObject|WScript\.Shell)\b", "tries to control Windows"),
    (r"type\s*=\s*[\"']?password", "asks for a password"),
]


# ---------- 1. QR codes ----------
def improved_versions(image):
    """Cleaner copies of an image, tried only when the normal read finds nothing."""
    gray = ImageOps.autocontrast(image.convert("L"))
    yield ImageOps.expand(gray, border=40, fill=255)                       # add a white border
    if max(gray.size) <= 1500:
        yield gray.resize((gray.width * 3, gray.height * 3), Image.LANCZOS)  # enlarge
    for radius in (4, 8):                                                  # sharpen a blurry QR
        sharp = gray.filter(ImageFilter.UnsharpMask(radius=radius, percent=400, threshold=0))
        yield sharp
        yield sharp.point(lambda p: 255 if p > 128 else 0)                 # pure black and white


def decode_qr(image, enhance=True):
    """Return every QR text found in one image. Improved copies are tried if needed."""
    found = read_qr(image)
    if not found and enhance:
        for better in improved_versions(image):
            found = [b.text for b in zxingcpp.read_barcodes(better) if b.text]
            if found:
                break
    return found


def read_qr(image):
    """zxing-cpp first, OpenCV second."""
    found = [b.text for b in zxingcpp.read_barcodes(image) if b.text]
    if found:
        return found
    text, _, _ = cv2.QRCodeDetector().detectAndDecode(np.array(image)[:, :, ::-1].copy())
    return [text] if text else []


def qr_from_image(data):
    return decode_qr(Image.open(io.BytesIO(data)).convert("RGB"))


def qr_from_pdf(data):
    """Turn each PDF page into an image and look for QR codes. Also collect clickable links.
    Returns two lists of (page, text)."""
    found, links = [], []
    with pymupdf.open(stream=data, filetype="pdf") as pdf:
        if pdf.needs_pass:
            raise ValueError("PDF is password protected")
        if len(pdf) > MAX_PDF_PAGES:
            raise ValueError(f"PDF has more than {MAX_PDF_PAGES} pages")
        for number, page in enumerate(pdf, start=1):
            pix = page.get_pixmap(dpi=200)
            image = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
            has_picture = bool(page.get_images())  # no need to enhance a page with only text
            found += [(number, text) for text in decode_qr(image, enhance=has_picture)]
            links += [(number, link["uri"]) for link in page.get_links()
                      if link.get("uri", "").lower().startswith(("http://", "https://"))]
    return found, links


# ---------- 2. UPI ----------
def parse_upi(payload):
    q = {key.lower(): value for key, value in parse_qs(urlsplit(payload).query).items()}
    get = lambda key: q.get(key, [None])[0]
    return {"payload": payload, "vpa": get("pa"), "payee": get("pn"),
            "amount": get("am"), "currency": get("cu"), "valid": bool(get("pa"))}


# ---------- 3. HTML and JavaScript files ----------
def script_reasons(text):
    return [reason for pattern, reason in SCRIPT_SIGNS if re.search(pattern, text, re.I)]


def check_file(filename, content_type, data):
    """Read an HTML or script attachment as plain text. It is never run."""
    ext = Path(filename).suffix.lower()
    is_html = ext in HTML_FILES or content_type == "text/html"
    is_script = ext in SCRIPT_FILES or "javascript" in content_type
    if not (is_html or is_script):
        return None
    reasons = script_reasons(data.decode("utf-8", errors="replace"))
    if is_script or ext == ".hta":
        reasons.insert(0, f"{ext or content_type} file can run code on the computer")
    if set(s.lower() for s in Path(filename).suffixes[:-1]) & FAKE_ENDINGS:
        reasons.append("double file extension hides the real type")
    return {"filename": filename, "type": "script" if is_script else "html",
            "suspicious": bool(reasons), "reasons": reasons}


# ---------- 4. Links ----------
def links_from_html(html):
    soup = BeautifulSoup(html, "html.parser")
    links = [(a["href"].strip(), a.get_text(strip=True)) for a in soup.find_all("a", href=True)]
    return [(u, t) for u, t in links if u.lower().startswith(("http://", "https://"))], soup.get_text(" ")


def links_from_text(text):
    return [u.rstrip(".,;:!?)]}'\"") for u in re.findall(r"https?://[^\s<>\"]+", text, re.I)]


# ---------- 5. Main function ----------
def process_email(raw):
    """Input: the bytes of a .eml file. Output: a dictionary for Member 2."""
    msg, identity = _parse_email(raw)
    return _extract_email(msg, identity)


def _parse_email(raw):
    """Validate the message and derive its ID before inspecting attachments."""
    if len(raw) > MAX_EMAIL_BYTES:
        raise ValueError("Email is larger than 10 MB")
    msg = message_from_bytes(raw, policy=policy.default)
    people = [a.lower() for _, a in getaddresses([str(msg["To"] or "")]) if "@" in a]
    if not people:
        raise ValueError("Not a valid email: no recipient found")

    message_id = str(msg["Message-ID"] or "").strip() or None
    key = message_id.encode() if message_id else raw
    return msg, {
        "email_id": "EMAIL-" + hashlib.sha256(key).hexdigest()[:10],
        "message_id": message_id,
        "user_id": people[0],
    }


def _extract_email(msg, identity):
    out = {
        **identity,
        "timestamp": None,
        "sender": str(msg["From"] or ""),
        "subject": str(msg["Subject"] or ""),
        "body_text": "",           # plain text of the email
        "body_html": "",           # raw HTML. Show it as text only, never render it
        "extracted_urls": [],      # every website link, QR links included
        "url_details": [],         # the same links, with where each was found
        "qr_payloads": [],         # raw text of every QR code
        "upi_details": [],
        "suspicious_files": [],
        "files_checked": [],       # one line per attachment or image
        "needs_review": False,
        "review_reasons": [],
    }

    def review(reason):
        out["needs_review"] = True
        out["review_reasons"].append(reason)

    details_by_url = {}

    def add_link(url, source, shown_text=None, file=None):
        if url not in details_by_url:
            detail = {"url": url, "source": source, "shown_text": shown_text, "file": file}
            details_by_url[url] = detail
            out["extracted_urls"].append(url)
            out["url_details"].append(detail)
        elif shown_text and shown_text != details_by_url[url]["shown_text"]:
            # The plain-text part can list the same destination before its HTML label.
            details_by_url[url].setdefault("additional_shown_texts", []).append(shown_text)

    def add_qr(text, source, file):
        out["qr_payloads"].append(text)
        if text.lower().startswith("upi:"):
            out["upi_details"].append(parse_upi(text))
        elif text.lower().startswith(("http://", "https://")):
            add_link(text, source, file=file)

    def add_file(part, name, kind, found, links_found=0):
        for source, text in found:
            add_qr(text, source, name)
        if not found:
            unread.append((name, part.get_content_disposition() != "attachment"))
        out["files_checked"].append({"file": name, "type": kind, "qr_found": len(found),
                                     "links_found": links_found, "suspicious": False})

    try:
        date = parsedate_to_datetime(str(msg["Date"]))
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        out["timestamp"] = date.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        review("email date is missing or broken")

    body_text, plain, unread = "", "", []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype, name = part.get_content_type(), part.get_filename() or ""
        data = part.get_payload(decode=True) or b""
        try:
            if name:
                report = check_file(name, ctype, data)
                if report:
                    if report["suspicious"]:
                        out["suspicious_files"].append(report)
                    links = []
                    if report["type"] == "html":
                        links = links_from_html(data.decode("utf-8", "replace"))[0]
                        for url, shown in links:
                            add_link(url, "html_attachment", shown, name)
                    out["files_checked"].append({"file": name, "type": report["type"], "qr_found": 0,
                                                 "links_found": len(links), "suspicious": report["suspicious"]})
                    continue
            if ctype.startswith("image/"):
                found = [("qr_image", text) for text in qr_from_image(data)]
                add_file(part, name or "(image in body)", "image", found)
            elif ctype == "application/pdf" or name.lower().endswith(".pdf"):
                codes, links = qr_from_pdf(data)
                add_file(part, name or "(pdf)", "pdf",
                         [(f"qr_pdf_page_{page}", text) for page, text in codes], len(links))
                for page, url in links:
                    add_link(url, f"pdf_link_page_{page}", file=name)
            elif ctype == "text/html":
                html = part.get_content()
                links, text = links_from_html(html)
                body_text += " " + text
                out["body_html"] += html
                for url, shown in links:
                    add_link(url, "html_body", shown)
                reasons = script_reasons(html)
                if reasons:
                    out["suspicious_files"].append({"filename": "(email body)", "type": "html",
                                                    "suspicious": True, "reasons": reasons})
            elif ctype == "text/plain" and not name:
                text = part.get_content()
                body_text += " " + text
                plain += text
                for url in links_from_text(text):
                    add_link(url, "text_body")
            elif name:
                raise ValueError("this file type is not supported yet")
        except Exception as error:  # one bad attachment must not stop the whole email
            review(f"could not read {name or ctype}: {error}")
            out["files_checked"].append({"file": name or ctype, "type": "unreadable", "qr_found": 0,
                                         "links_found": 0, "suspicious": False})

    out["body_text"] = (plain or body_text).strip()

    # A logo inside the email body is normal. An attached file with no readable QR is not,
    # when the email talks about a QR code.
    if re.search(r"\b(qr|scan)\b", body_text, re.I):
        for name, is_logo in unread:
            if not is_logo or not out["qr_payloads"]:
                review(f"email mentions a QR code, but none could be read in {name}")
    return out


# ---------- 6. Many emails ----------
def process_many(paths, known_ids=()):
    """Read many .eml files. An email whose email_id was already seen is skipped.

    known_ids: email_ids already saved in the database, so repeats are skipped there too.
    """
    seen, files, results = set(known_ids), [], []
    for path in map(Path, paths):
        row = {"file": path.name, "status": "ok", "email_id": None, "error": None}
        try:
            msg, identity = _parse_email(path.read_bytes())
            row["email_id"] = identity["email_id"]
            if row["email_id"] in seen:
                row["status"] = "duplicate"
            else:
                results.append(_extract_email(msg, identity))
                seen.add(row["email_id"])
        except Exception as error:  # one bad email must not stop the others
            row["status"], row["error"] = "error", str(error)
        files.append(row)
    count = lambda status: sum(row["status"] == status for row in files)
    summary = {"total": len(files), "ok": count("ok"), "duplicate": count("duplicate"), "error": count("error"),
               "links": sum(len(r["extracted_urls"]) for r in results),
               "qr_codes": sum(len(r["qr_payloads"]) for r in results),
               "suspicious_files": sum(len(r["suspicious_files"]) for r in results),
               "needs_review": sum(r["needs_review"] for r in results)}
    return {"summary": summary, "files": files, "results": results}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python module_a.py <file.eml or folder>")
    target = Path(sys.argv[1])
    if not target.exists():
        sys.exit(f"Not found: {target}. Run this inside the module_a folder and check the spelling.")
    if target.is_dir():
        output = process_many(sorted(target.glob("*.eml")))
        output.pop("results")  # too long to print
    else:
        output = process_email(target.read_bytes())
    text = json.dumps(output, indent=2, ensure_ascii=False)
    sys.stdout.reconfigure(encoding="utf-8")
    print(text)
