"""Creates 19 made-up test emails in the samples folder. None of them is harmful.

Run:  python make_samples.py
All fake sites end in .example, which is reserved and can never be a real website.
"""
import io
from email.message import EmailMessage
from pathlib import Path

import pymupdf
import qrcode
from PIL import Image, ImageFilter, ImageOps

OUT = Path(__file__).parent / "samples"
FAKE = "http://sbi-kyc-update.example/login?user=asha"
SHORT = "http://qr-go.example/k7"


def qr_image(text):
    qr = qrcode.QRCode(box_size=8, border=4)
    qr.add_data(text)
    return qr.make_image().convert("RGB")


def png(image):
    buffer = io.BytesIO()
    image.save(buffer, "PNG")
    return buffer.getvalue()


def pdf_with(image):
    doc = pymupdf.open()
    doc.new_page().insert_text((72, 100), "KYC notice. See the next page.")
    doc.new_page().insert_image(pymupdf.Rect(150, 150, 400, 400), stream=png(image))
    return doc.tobytes()


def save(name, subject, body, html=None, images=(), pdf=(), files=(), sender="SBI Support <help@sbi-kyc-update.example>",
         date="Tue, 29 Dec 2026 10:00:00 +0530", message_id=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "Asha <Asha@demo.example>", subject
    m["Message-ID"] = f"<{message_id or name}@demo.example>"
    if date:
        m["Date"] = date
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for i, image in enumerate(images, 1):
        m.add_attachment(png(image), maintype="image", subtype="png", filename=f"qr{i}.png")
    for i, data in enumerate(pdf, 1):
        m.add_attachment(data, maintype="application", subtype="pdf", filename=f"notice{i}.pdf")
    for filename, subtype, text in files:
        m.add_attachment(text.encode(), maintype="text", subtype=subtype, filename=filename)
    (OUT / f"{name}.eml").write_bytes(m.as_bytes())


def main():
    OUT.mkdir(exist_ok=True)
    college = "College Office <office@college.example>"
    whole = qr_image(SHORT)
    w, h = whole.size

    # Risky
    save("01_phishing_qr", "KYC pending", "Your KYC is pending. Scan the QR to continue.", images=[whole])
    save("02_qr_in_pdf", "KYC notice", "Please open the attached notice.", pdf=[pdf_with(qr_image(FAKE))])
    save("03_html_attachment", "Secure message", "Open the attached file to read your message.",
         files=[("statement.pdf.html", "html",
                 '<html><body><form><input type="password"></form><script>/* harmless demo */ '
                 'var note = atob("aGVsbG8=");</script><a href="' + FAKE + '">Continue</a></body></html>')])
    save("04_js_attachment", "Invoice", "Invoice attached.",
         files=[("invoice.js", "javascript", "// harmless demo file\nvar note = 'hello';")])
    save("05_upi_refund", "Refund ready", "Scan to receive your refund.",
         images=[qr_image("upi://pay?pa=refund.help@okbank&pn=SBI%20Refund&am=4999.00&cu=INR")])
    save("06_split_qr", "Account locked", "Scan the QR code to unlock your account.",
         images=[whole.crop((0, 0, w // 2, h)), whole.crop((w // 2, 0, w, h))])
    save("07_link_mismatch", "Verify account", "Please view this email in HTML.",
         html=f'<p>Verify here: <a href="{FAKE}">https://sbi.co.in</a></p>')

    pair = Image.new("RGB", (w * 2 + 60, h + 40), "white")   # one image holding two QR codes
    pair.paste(qr_image("http://image-one.example/a"), (0, 0))
    pair.paste(qr_image("upi://pay?pa=refund.help@okbank&am=10"), (w + 60, 0))
    save("13_many_files", "Documents", "Scan the QR codes in the attached files.",
         pdf=[pdf_with(qr_image(f"http://pdf-{n}.example/x")) for n in ("one", "two", "three")],
         files=[(f"page{i}.html", "html", f'<a href="http://html-{i}.example/">Open</a><script>var a = 1;</script>')
                for i in (1, 2)],
         images=[pair, whole.crop((0, 0, w // 2, h))])

    # Safe
    save("08_safe_plain", "Exam timetable", "The exam timetable is on the notice board.", sender=college)
    save("09_safe_link", "Library fair", "Details: https://citylibrary.example/events/book-fair.", sender=college)
    save("10_safe_qr", "Book fair", "Scan the QR for event details.", sender=college,
         images=[qr_image("https://citylibrary.example/events/book-fair")])
    save("11_two_qr", "Fest passes", "Scan the QR for each day.", sender=college,
         images=[qr_image("https://fest.example/day1"), qr_image("https://fest.example/day2")])
    save("12_no_date", "Reminder", "Please return your library books.", sender=college, date=None)

    # Difficult cases
    link = qr_image(FAKE)
    save("14_difficult_qr", "KYC pending", "Scan the QR codes.",
         images=[link.rotate(30, expand=True, fillcolor="white"), ImageOps.invert(link),
                 link.filter(ImageFilter.GaussianBlur(5))])
    save("15_no_qr_image", "Campus photo", "Here is the photo from today.", sender=college,
         images=[Image.new("RGB", (300, 200), "skyblue")])
    plain_pdf = pymupdf.open()
    plain_pdf.new_page().insert_text((72, 100), "Holiday list for January.")
    save("16_pdf_without_qr", "Holiday list", "The list is attached.", sender=college, pdf=[plain_pdf.tobytes()])
    save("17_duplicate_of_01", "KYC pending", "Your KYC is pending. Scan the QR to continue.", images=[whole],
         message_id="01_phishing_qr")
    save("18_upi_missing_id", "Refund", "Scan to receive your refund.",
         images=[qr_image("upi://pay?pn=SBI%20Refund&am=500")])
    (OUT / "19_broken_email.eml").write_bytes(
        b"To: asha@demo.example\nDate: Tue, 29 Dec 2026 10:00:00 +0530\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="cut"\n\n--cut\nContent-Type: text/plain\n\n'
        b"See http://broken.example/x\n--cut\nContent-Type: image/png\n"
        b"Content-Transfer-Encoding: base64\n\n@@@@not an image")
    print("Created 19 emails in", OUT)


if __name__ == "__main__":
    main()
