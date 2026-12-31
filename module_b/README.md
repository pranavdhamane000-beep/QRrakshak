# QRakshak — Module B: URL Phishing Intelligence

Offline hybrid URL phishing intelligence engine for the **QRakshak** FZ-1 Quishing-to-Incident prototype. Combines a lexical `TfidfVectorizer` + `LogisticRegression` model trained on **UCI PhiUSIIL (ID 967)** with a deterministic offline rule engine covering IPv4/IPv6 hosts, local short-link resolution, Indian brand impersonation, and structural/credential phishing signals.

---

## Strict Guarantees

- **100% Offline-by-Default:** Zero outbound HTTP calls, DNS lookups, or live URL visits during inference or testing. `tldextract` is strictly configured with `suffix_list_urls=()` and `cache_dir=None` (bundled Public Suffix List snapshot only, plus explicit handling for India's RBI `.bank.in` suffix).
- **No Fabricated Values:** Empty/malformed URLs or missing model artifacts return controlled error objects with `ml_probability: null` (never `0`).
- **Performance:** Warm single-URL local inference averages **3.58 ms** (max **11.21 ms** across 31 fixtures; well under the `< 1 second` target).
- **Data Standards:** `user_id` is normalized to lowercase email, `email_id` is preserved verbatim, timestamps use UTC ISO 8601 (`...Z`), and risk levels are `LOW`, `MEDIUM`, or `HIGH` (with `manual_review: true` for unknown short links and controlled errors).
- **Boundaries Respected:** `app.py` and `database.py` (Member 4) were not modified.

---

## Directory Structure

```text
module_b/
├── __init__.py
├── brand_list.json          # Curated verified official Indian brand domains (18 entities)
├── shortlink_map.json       # Offline demo short-link resolution map + known shorteners
├── rule_engine.py           # Offline deterministic rule engine (IPv4/IPv6, brand, short-link, lexical)
├── url_normalizer.py        # Shared ML URL normalization ('strip_scheme_and_www') for train/inference parity
├── train_model.py           # Reproducible leak-free UCI PhiUSIIL training & evaluation pipeline
├── url_analyzer.py          # Main analyze_url() interface fusing ML + rules into JSON contract
├── README.md                # This documentation
└── artifacts/
    ├── vectorizer.joblib    # Saved FeatureUnion(char_wb 3-5 + word 1-2) TfidfVectorizer
    ├── model.joblib         # Saved LogisticRegression classifier
    └── eval_report.json     # Full audit trail, normalization flag, label convention, confusion matrix, metrics
sample_data/
└── module_b/
    └── url_fixtures.json    # 50 synthetic test fixtures (incl. 18 hard-negative deep-path benign URLs)
tests/
└── test_module_b.py         # Comprehensive pytest acceptance suite (50 checks)
requirements.txt             # Python dependencies
```

---

## Setup & Dependencies

Python 3.11+ is recommended.

```powershell
# Using uv (recommended)
uv venv --python 3.11 .venv
uv pip install --python .venv\Scripts\python.exe -r requirements.txt

# Or standard venv + pip
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Core dependencies: `scikit-learn>=1.3`, `joblib>=1.3`, `tldextract>=5.1`, `pandas>=2.0`, `numpy>=1.24`, `pytest>=7.4`.

---

## Training Pipeline (Reproducible)

```powershell
.venv\Scripts\python.exe -m module_b.train_model `
  --data-path <path\to\PhiUSIIL_Phishing_URL_Dataset.csv> `
  --extra-data-path <path\to\malicious_phish.csv> <path\to\ealvaradob_urls.json> `
  --extra-phishing-label auto 1 `
  --output-dir module_b\artifacts
```

Supports `.csv`, `.json`, and `.jsonl` extra datasets, multiple `--extra-data-path` entries, per-source `--extra-phishing-label` hints, and automatic defanged-URL refanging (`hxxp`/`hxxps`/`[.]`/`(.)`/`{.}`/`[:]`) during ingestion via `refang_url()`.

### Dataset Discipline & Conflict Audit (`eval_report.json`)

- **Primary (`primary_phiusiil`):** UCI PhiUSIIL Phishing URL Dataset (ID 967) — `235,795` rows (`134,850` legitimate, `100,945` phishing; `benign has_slash = 0.0000`, `phishing has_slash = 0.5986`). All `54` non-URL columns dropped; raw `label = 0` empirically verified as **phishing**.
- **Extra 1 (`extra_1_malicious_phish`):** `malicious_phish.csv` (`bgspaditya/phishing-dataset`) — retained `522,214` rows (`428,103` `'benign'`, `94,111` `'phishing'`; dropped `'defacement'` `96,457` and `'malware'` `32,520`).
- **Extra 2 (`extra_2_ealvaradob_urls`):** `ealvaradob/phishing-dataset` (`urls.json`, fallback after Mendeley Data's `PhishBD_2026.csv` download returned a Cloudflare challenge) — `835,697` balanced rows (`444,933` benign `has_slash = 0.9988`, `390,764` phishing `has_slash = 0.6627`, `label = 1` phishing, `4` URLs refanged).
  - Cross-dataset label check: **0 internal conflicts** inside `ealvaradob`; **`683 / 683` (100%) agreement** with `PhiUSIIL`; `95,991` conflicting URLs between `malicious_phish` and `ealvaradob` (`191,998` raw rows) were **automatically dropped**.
- **Deduplication & Hygiene:** Removed `191,998` raw conflict rows, `364,428` exact duplicates, `283` normalized conflict rows, and `17,007` normalized duplicates → **`1,019,990` unique normalized URLs** across **`484,798` unique registered domains**.
- **Merged Slash Balance:** `legitimate_0 = 0.7567`, `phishing_1 = 0.5886`, `overall = 0.6801`.
- **Leak-Free Split:** `GroupShuffleSplit` by offline-extracted registered domain:
  - Train: `821,689` rows (`387,838` unique domains, phishing rate `45.04%`)
  - Test: `198,301` rows (`96,960` unique domains, phishing rate `47.64%`)
  - **`domain_overlap_count = 0`**, **`normalized_url_overlap_count = 0`**
- **Shared ML URL Normalization (`"ml_url_normalization": "strip_scheme_and_www"`):** Both `train_model.py` and `url_analyzer.py` call `normalize_url_for_ml()` before `TfidfVectorizer`. The **original unstripped URL** is always passed to `rule_engine.py`.

### Held-Out Test Evaluation (4-Stage Progression)

| Metric | Stage 1: Raw PhiUSIIL | Stage 2: Norm PhiUSIIL | Stage 3: 2 Datasets | **Stage 4: 3 Datasets (Active)** |
| :--- | ---: | ---: | ---: | ---: |
| **Precision** | 0.9999 | 0.9406 | 0.7715 | **0.8671** |
| **Recall** | 0.9899 | 0.7205 | 0.6266 | **0.8739** |
| **F1** | 0.9949 | 0.8160 | 0.6915 | **0.8705** |
| **Accuracy** | 0.9962 | 0.8791 | 0.8566 | **0.8761** |
| **FPR** (`FP / (FP + TN)`) | 0.0000 | 0.0270 | 0.0641 | **0.1219** |
| **ROC-AUC** | 0.9985 | 0.9242 | 0.9129 | **0.9487** |
| **PR-AUC** | 0.9985 | 0.9148 | 0.8162 | **0.9413** |

Per-source held-out test slices (Stage 4):
- `primary_phiusiil` (`n = 44,339`): Precision `0.7404`, Recall `0.8331`, F1 `0.7840`, FPR `0.1910`, ROC-AUC `0.9055`
- `extra_1_malicious_phish` (`n = 79,148`): Precision `0.5688`, Recall `0.8624`, F1 `0.6855`, FPR `0.0945`, ROC-AUC **`0.9535`**
- `extra_2_ealvaradob_urls` (`n = 74,814`): Precision **`0.9833`**, Recall **`0.8863`**, F1 **`0.9323`**, FPR `0.1279`, ROC-AUC **`0.9495`**

Confusion matrix (Stage 4, `labels = [legitimate (0), phishing (1)]`):

```text
TN =  91,168   FP = 12,659
FN =  11,913   TP = 82,561
```

### Hard-Negative Deep-Path Benign Benchmark (`18` URLs)

| Stage | Mean `ml_probability` | `LOW` | `MEDIUM` | `HIGH` | `docs.python.org/.../ipaddress.html` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Stage 1: Raw PhiUSIIL | `0.8912` | 6 | 12 | 0 | `0.9980` (`MEDIUM`) |
| Stage 2: Norm PhiUSIIL | `0.8043` | 8 | 10 | 0 | `0.9932` (`MEDIUM`) |
| Stage 3: 2 Datasets | `0.4933` | 11 | 7 | 0 | `0.8434` (`MEDIUM`) |
| **Stage 4: 3 Datasets** | **`0.1639` (`-0.7273`)** | **`18 / 18`** | **`0`** | **`0`** | **`0.0073` (`LOW`)** |

| Fixture | URL | Stage 3 ML | Stage 4 ML | Final | Risk Change |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `HARDNEG-001` | `https://docs.python.org/3/library/ipaddress.html` | 0.8434 | **0.0073** | 0.0040 | **`MEDIUM → LOW`** |
| `HARDNEG-002` | `https://github.com/scikit-learn/scikit-learn/blob/main/README.rst` | 0.9797 | **0.4526** | 0.2489 | **`MEDIUM → LOW`** |
| `HARDNEG-003` | `https://en.wikipedia.org/wiki/Multi-factor_authentication` | 0.5109 | **0.0009** | 0.0005 | `LOW → LOW` |
| `HARDNEG-004` | `https://developer.mozilla.org/en-US/docs/Web/HTTP/Status` | 0.9886 | **0.0390** | 0.0215 | **`MEDIUM → LOW`** |
| `HARDNEG-005` | `https://arxiv.org/abs/2305.12345` | 0.7934 | **0.0901** | 0.0496 | **`MEDIUM → LOW`** |
| `HARDNEG-006` | `https://stackoverflow.com/questions/123456/python-tfidf-example` | 0.2681 | **0.0027** | 0.0015 | `LOW → LOW` |
| `HARDNEG-007` | `https://cloud.google.com/docs/security/overview?hl=en` | 0.7556 | **0.0970** | 0.1074 | **`MEDIUM → LOW`** |
| `HARDNEG-008` | `https://incometaxindia.gov.in/pages/downloads/income-tax-return.aspx` | 0.2726 | **0.1060** | 0.0583 | `LOW → LOW` |
| `HARDNEG-009` | `https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=50000` | 0.0318 | **0.0794** | 0.0437 | `LOW → LOW` |
| `HARDNEG-010` | `https://pypi.org/project/scikit-learn/1.5.0/` | 0.7741 | **0.2192** | 0.1206 | **`MEDIUM → LOW`** |
| `HARDNEG-011` | `https://scikit-learn.org/stable/modules/feature_extraction.html#text-feature-extraction` | 0.2006 | **0.0183** | 0.0551 | `LOW → LOW` |
| `HARDNEG-012` | `https://ncert.nic.in/textbook.php?jemh1=1-15` | 0.0576 | **0.0440** | 0.0242 | `LOW → LOW` |
| `HARDNEG-013` | `https://www.sebi.gov.in/legal/circulars/jul-2024/circular-on-cybersecurity.html` | 0.1114 | **0.0786** | 0.0882 | `LOW → LOW` |
| `HARDNEG-014` | `https://www.isro.gov.in/missions/chandrayaan-3/overview` | 0.0579 | **0.0084** | 0.0046 | `LOW → LOW` |
| `HARDNEG-015` | `https://digilocker.gov.in/web/home/services` | 0.2500 | 0.3362 | 0.1849 | `LOW → LOW` |
| `HARDNEG-016` | `https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.html?highlight=dataframe` | 0.5794 | **0.2841** | 0.2013 | **`MEDIUM → LOW`** |
| `HARDNEG-017` | `https://www.mygov.in/campaigns/cyber-swachhta-kendra/` | 0.9868 | 0.9040 | 0.4972 | `LOW → LOW` |
| `HARDNEG-018` | `https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website` | 0.4167 | **0.1829** | 0.1006 | `LOW → LOW` |

### Latency & Artifact Size (Stage 3 vs. Stage 4)

- **Stage 3:** warm avg `1.58 ms`, max `4.47 ms` | `model.joblib` `1.20 MB`, `vectorizer.joblib` `1.74 MB`
- **Stage 4 (active):** warm avg **`1.46 ms`**, max **`4.60 ms`** | `model.joblib` **`1.21 MB`**, `vectorizer.joblib` **`1.76 MB`**

---

## Usage (Python Integration API)

```python
from module_b.url_analyzer import analyze_url

result = analyze_url(
    url="http://sbi-kyc-update.xyz/login?verify=pan",
    email_id="EMAIL008",
    user_id="Asha@Example.com",
)
```

### URL evidence and encoding

- Short links match their offline entry with case-insensitive scheme and host. The code,
  query, port, user information and fragment must match. Unrecognized links require review.
- The rules examine path and query keywords after one decoding pass. For length and
  lexical scoring, only percent-encoded ASCII letters and digits are decoded. Reserved
  separators stay encoded. The original URL is retained, and unknown short codes stay opaque.
- A path-only brand mention needs an independent credential keyword. A repeated brand
  alias cannot corroborate itself. Short brand substitutions such as a digit in place
  of a letter are checked as whole tokens with credential context.
- These inference changes leave the fitted model, vectorizer, weights and risk thresholds
  unchanged. The training report describes the original model evaluation.

### Fusion Formula & Guardrails

1. **Base Weighted Score:**
   $$\text{final\_score} = 0.55 \times \text{ml\_probability} + 0.45 \times \left(\frac{\text{rule\_score}}{100}\right)$$
2. **Risk Thresholds:**
   - `LOW`: `final_score < 0.35`
   - `MEDIUM`: `0.35 <= final_score < 0.70`
   - `HIGH`: `final_score >= 0.70`
3. **Explicit Security Guardrails (always recorded in `reasons`):**
   - **Indian Brand Impersonation Floor:** When `brand_impersonation` is triggered and `rule_score >= 65`, `final_score` is floored at `0.75` (`HIGH`).
   - **Critical Rule-Severity Floor:** When `rule_score >= 90` (e.g., IPv4/IPv6 + plain HTTP + unusual port + credential path), `final_score` is floored at `0.75` (`HIGH`).
   - **Verified Official Brand Domain Cap:** When the registered domain matches `module_b/brand_list.json` exactly with no `@` obfuscation, no punycode, and `rule_score <= 10`, raw `ml_probability` is preserved verbatim and `risk_level` is capped at `LOW`.
   - **Unknown Short-Link Guardrail:** Shortener domains not present in `module_b/shortlink_map.json` always set `manual_review: true`, start at `rule_score >= 50`, and are never rated `LOW`.

---

## Output Schema (Frozen Contract + Metadata)

Core contract keys are always present: `email_id`, `user_id`, `url`, `ml_probability`, `rule_score`, `final_score`, `risk_level`, `reasons`. Supplementary metadata keys: `resolved_url`, `manual_review`, `timestamp` (UTC ISO 8601), `error`.

### Example — High-Risk Indian Brand Impersonation

```json
{
  "email_id": "EMAIL008",
  "user_id": "asha@example.com",
  "url": "http://sbi-kyc-update.xyz/login?verify=pan",
  "resolved_url": null,
  "ml_probability": 0.9999,
  "rule_score": 100,
  "final_score": 0.9999,
  "risk_level": "HIGH",
  "manual_review": false,
  "reasons": [
    "unencrypted HTTP scheme",
    "suspicious top-level domain '.xyz'",
    "multiple hyphens in domain label (2)",
    "Indian brand impersonation suspected: 'sbi' (State Bank of India (SBI)) in non-official domain 'sbi-kyc-update.xyz'",
    "credential-related keyword(s): kyc, login, pan, update",
    "credential-related keyword(s) over unencrypted HTTP",
    "ML lexical indicator: 'http'",
    "ML lexical indicator: 'xyz'",
    "ML lexical indicator: 'login'"
  ],
  "timestamp": "2026-12-30T09:25:00.663439Z",
  "error": null
}
```

### Example — Controlled Error (Empty / Malformed URL)

```json
{
  "email_id": "EMAIL026",
  "user_id": "asha@example.com",
  "url": "",
  "resolved_url": null,
  "ml_probability": null,
  "rule_score": null,
  "final_score": null,
  "risk_level": null,
  "manual_review": true,
  "reasons": [
    "invalid or malformed URL: URL is empty"
  ],
  "timestamp": "2026-12-30T09:25:00.674956Z",
  "error": "invalid_url: URL is empty"
}
```

### Example — Unknown Short Link (`manual_review: true`)

```json
{
  "email_id": "EMAIL020",
  "user_id": "asha@example.com",
  "url": "https://bit.ly/unmapped-mystery-qr-999",
  "resolved_url": null,
  "ml_probability": 0.9978,
  "rule_score": 50,
  "final_score": 0.7738,
  "risk_level": "HIGH",
  "manual_review": true,
  "reasons": [
    "manual review required: unknown short link domain 'bit.ly' not in offline map",
    "ML lexical indicator: 'https'",
    "ML lexical indicator: 'ly'",
    "ML lexical indicator: 'https bit'"
  ],
  "timestamp": "2026-12-30T09:25:00.670936Z",
  "error": null
}
```

---

## Testing & Verification Report

```powershell
.venv\Scripts\python.exe -m pytest -v tests/test_module_b.py
```

**Latest integrated run** included 59 passing Module B tests. See the
[pipeline report](../PIPELINE_CHECK.md) for the V2 comparison.

What is verified:
- `normalize_url_for_ml()` parity (scheme/`www.` stripping, authority lowercasing, path/query/fragment preservation) while `rule_engine.py` continues evaluating the original unstripped URL.
- `eval_report.json` records `"ml_url_normalization": "strip_scheme_and_www"`, `domain_overlap_count == 0`, and `normalized_url_overlap_count == 0`.
- Outbound network/DNS calls monkeypatched to hard-fail (`socket.create_connection`, `socket.getaddrinfo`, `socket.socket.connect`).
- `tldextract` strictly offline (`suffix_list_urls == ()`) with RBI `.bank.in` suffix support.
- Malformed/empty URLs and missing model artifacts return controlled errors with `ml_probability: None`.
- IPv4 & IPv6 detection differentiates benign HTTPS hosts from suspicious HTTP + unusual port + credential combinations.
- Verified official Indian brand domains never trigger impersonation or false `HIGH` alerts; short-brand naive substring false positives (`taxis.com`, `wasabi.com`, `pnpm.io`, `bank-alert.com`) do not trigger.
- Brand impersonation detects exact alias abuse, subdomain abuse, edit-distance typosquatting, homoglyphs (`ic1cibank`), and `@` userinfo spoofing.
- Known short links resolve strictly locally; unknown short links set `manual_review: true` and are never rated `LOW`.
- Synthetic training pipeline test confirms column dropping, PhiUSIIL label mapping, exact/conflicting deduplication, `domain_overlap_count == 0`, and `normalized_url_overlap_count == 0`.
- All 50 fixtures in `sample_data/module_b/url_fixtures.json` pass end-to-end offline, including all 18 `hard_negative_deep_path` benign URLs (**0 classified `HIGH`**).
- Warm inference latency stays well under `< 1.0s` per URL.

---

## Known Limitations

1. **Multi-Dataset Noise & Class Balance:** Augmenting PhiUSIIL (`has_slash_rate = 0.0000` for benign) with `malicious_phish.csv` eliminated the zero-slash shortcut (`legitimate_0 = 0.7579`, `phishing_1 = 0.6714`) and dropped hard-negative mean `ml_probability` from `0.8912` to `0.4933`. However, `malicious_phish.csv` shifts the phishing prevalence down to `25.6%` and includes older/noisier PhishTank URLs (`8,320` conflicting normalized URLs were automatically dropped). As a result, fixed-threshold `F1` on the combined domain-disjoint split is `0.6915` (with `ROC-AUC = 0.9129`, `0.9208` on `extra_deep_path`), and a few uncommon developer docs paths (`github.com/...`, `developer.mozilla.org/...`) still sit in `MEDIUM` (never `HIGH`). For production, consider a calibrated non-linear model (e.g., gradient boosted trees over lexical features + n-grams) and threshold tuning aligned with SOC alert budgets.
2. **Offline Short-Link Map Scope:** Only demo URLs present in `module_b/shortlink_map.json` resolve offline. Any unmapped shortener link cannot be expanded without live network access and is flagged `manual_review: true`.
3. **Lexical-Only Scope:** Module B performs zero live HTTP fetches, TLS certificate inspection, DOM/HTML analysis, screenshot OCR, or WHOIS age checks. Newly registered clean-looking phishing domains without brand keywords or suspicious TLDs may evade lexical rules.
4. **Curated Brand Registry:** `brand_list.json` covers 18 major Indian banking, payments, transit, and government entities; additional regional banks or state portals should be appended as deployment expands.
5. **Cold Start Load Time.** FastAPI awaits `URLAnalyzer.preload()` once per worker at startup. This loads both artifacts and checks a real offline prediction. All URL and email requests reuse that instance. Standalone `analyze_url()` callers still share a lazily loaded default analyzer.
