# QRakshak: Module A (Email, QR and UPI)

Owner: Piyush (Member 1)

Reads a suspicious `.eml` email and returns every link, QR code, UPI payment and suspicious file in one dictionary.
It never opens a link and never runs an attachment.

## Setup

From the project root (`D:\DT`):

```
pip install -r requirements.txt
```

## Run (from the project root)

| Task | Command |
|---|---|
| Create the 19 sample emails | `python module_a/make_samples.py` |
| Run Module A tests (expect `29 passed`) | `python -m pytest tests/test_module_a.py` |
| Read one email | `python module_a/module_a.py module_a/samples/01_phishing_qr.eml` |
| Read all emails in a folder | `python module_a/module_a.py module_a/samples` |

## Use it from another module

```python
from module_a import process_email, process_many

data = process_email(open("module_a/samples/01_phishing_qr.eml", "rb").read())
print(data["extracted_urls"])

# Many emails. Repeated emails are skipped.
batch = process_many(["a.eml", "b.eml"], known_ids=ids_already_in_database)
print(batch["summary"])
```

`process_email()` raises `ValueError` if the file is not an email or is larger than 10 MB.

## Output of `process_email()`

| Field | Meaning |
|---|---|
| `email_id` | ID made from the Message-ID, or from the file content if there is none. Same email = same ID |
| `message_id`, `sender`, `subject` | Email headers |
| `user_id` | Recipient's email address in lowercase |
| `timestamp` | Time in UTC, or `null` if missing |
| `body_text`, `body_html` | Email text. **Never render `body_html`**; show it as plain text only |
| `extracted_urls` | All website links, QR links included |
| `url_details` | The same links with `source`, `shown_text` and `file` |
| `qr_payloads` | Text of every QR code |
| `upi_details` | UPI ID (`vpa`), payee, amount, currency, `valid` |
| `suspicious_files` | HTML and script files with warning signs, and the reasons |
| `files_checked` | One line per attachment |
| `needs_review`, `review_reasons` | `true` if a person must check the email |

## Duplicate emails

`process_many()` skips repeats in the same batch. Pass the IDs already saved as `known_ids` to skip those too.
In SQLite, make `email_id` the `PRIMARY KEY` and use `INSERT OR IGNORE`.

## Libraries

zxing-cpp and OpenCV (QR), PyMuPDF (PDF), Pillow (images), BeautifulSoup (HTML), pytest (tests).

## Test report

- 29 of 29 tests pass, with internet access blocked.
- QR recall: 40 of 40 on computer-made images: clean, rotated, inverted, blurry, low contrast and small.

## Known limits

- Very blurry QR codes, and QR codes split into two images, cannot be read.
- PDFs with a password or more than 10 pages go to manual review.
- ZIP, Word and Excel files are not opened. They go to manual review.
- Links typed as plain text inside a PDF, and scripts inside a PDF, are not checked.
- "Suspicious" means warning signs were found. It is not proof of malware.
