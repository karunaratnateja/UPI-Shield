# 🛡️ UPI Shield – AI-Powered UPI Fraud Detection & Protection System

> **Tagline:** *Scan Smart. Stay Safe. Pay Securely.*

UPI Shield is a security platform designed to help users inspect potentially fraudulent UPI payment links, web URLs, and QR codes **before** initiating payments.

---

## 1. Problem Statement
Digital payments via UPI have grown rapidly, making users frequent targets for:
- Fake cashback and reward links
- Phishing websites impersonating banks, KYC portals, and utilities
- Tampered or deceptive QR codes
- Misleading UPI collect requests and fake customer support scams

Ordinary users often lack a safe way to inspect a payment link or QR payload before opening it in a payment app.

## 2. Proposed Solution
UPI Shield provides a safe, SSRF-protected pre-payment inspection workspace that:
1. Authenticates users with salted `bcrypt` password hashing and isolates all user data in SQLite.
2. Safely parses HTTP/HTTPS URLs and `upi://pay?...` URIs without ever opening or fetching submitted links.
3. Decodes uploaded QR code images locally in memory via OpenCV (`cv2.QRCodeDetector`).
4. Combines rule-based heuristics, optional live Threat Intelligence APIs, and an optional Random Forest ML classifier into a transparent `0–100` risk score with plain-language explanations.
5. Delivers localized alerts and safety guidance in **English**, **Telugu (`తెలుగు`)**, and **Hindi (`हिन्दी`)**.

---

## 3. Key Features
- **User Authentication & Privacy:** Registration, Login, Logout, Change Password, email/strength validation, password visibility eye toggles, and strict `user_id` data isolation.
- **UPI Link & URL Fraud Detection:** Analyzes HTTPS usage, raw IP hostnames, URL shorteners, embedded `@` credentials, suspicious TLDs, Punycode (`xn--`), brand lookalikes, phishing keywords, redirect parameters, and `upi://` URI parameters (`pa`, `pn`, `am`, `cu`, `tn`, `tr`).
- **QR Code Fraud Detection:** Supports PNG, JPG, JPEG, and WEBP uploads; handles single or multiple QR codes per image; extracts UPI parameters or embedded URLs; rejects invalid/corrupted uploads.
- **Centralized Risk Scoring & Explainability:** Deduplicated `0–100` scoring (`0–29` Low Risk, `30–69` Medium Risk, `70–100` High Risk) showing detected indicators, passed checks, unavailable checks, and actionable recommendations.
- **Live Threat Intelligence (Optional):** Integrates Google Safe Browsing API v4, URLhaus API v1, and VirusTotal API v3 with SQLite TTL caching, timeouts, and graceful fallbacks.
- **AI/ML Pipeline (Dataset-Driven):** 20-feature extractor (`ml/feature_extraction.py`), dataset validator/trainer (`ml/train_model.py`), evaluator (`ml/evaluate.py`), and cached predictor (`ml/predict.py`).
- **Scan History & Dashboard Analytics:** Real SQLite-computed KPIs, 7-day trend, risk distribution, scan-type breakdown, multi-criteria filtering (type, risk level, detection result, date range, search), pagination, scan detail inspector, and sanitized CSV export.
- **Fraud Reporting:** Persistent SQLite report log (`Submitted` status) with safe UUID-renamed evidence uploads.
- **Multilingual & Theme Support:** Live switching between **English**, **Telugu**, and **Hindi**, plus **Light** and **Dark** cybersecurity themes.

---

## 4. Technology Stack
- **Frontend:** Python, Streamlit, Custom CSS, HTML, Plotly
- **Backend & Security:** SQLite3, `bcrypt`, `python-dotenv`, `requests`
- **QR & Image Processing:** `opencv-python-headless`, `pillow`, `numpy`
- **Machine Learning:** `scikit-learn`, `joblib`, `pandas`, `numpy`

---

## 5. Project Folder Structure
```text
UPI Shield/
├── app.py                          # Entry point, auth gate & protected routing
├── requirements.txt                # Python dependencies
├── .env.example                    # Environment variable template (no secrets)
├── .gitignore                      # Excludes .env, SQLite DB, uploads & models
├── .streamlit/config.toml          # Streamlit server & base theme config
├── assets/
│   ├── logo.svg                    # Vector shield logo
│   └── styles.css                  # Light/Dark cybersecurity CSS + Noto fonts
├── auth/
│   ├── authentication.py           # Signup, login, logout, password change
│   └── password_utils.py           # Salted bcrypt hashing & verification
├── database/
│   ├── db.py                       # SQLite connection, schema & indexes
│   └── models.py                   # Parameterized user-scoped repositories
├── detection/
│   ├── url_analyzer.py             # Safe static URL & UPI link analyzer
│   ├── upi_parser.py               # upi:// URI parameter parser
│   ├── qr_decoder.py               # Multi-QR OpenCV decoder
│   ├── qr_analyzer.py              # Integrated QR fraud analyzer
│   ├── risk_engine.py              # Centralized 0-100 risk scoring engine
│   └── explainability.py           # Plain-language explanations & recommendations
├── ml/
│   ├── feature_extraction.py       # 20 deterministic URL features
│   ├── train_model.py              # Dataset validation & RF/LR/DT training
│   ├── evaluate.py                 # Accuracy, Precision, Recall, F1 & Confusion Matrix
│   ├── predict.py                  # Cached joblib model loader & predictor
│   └── saved_model/                # Trained model & metrics output directory
├── threat_intelligence/
│   ├── __init__.py                 # Threat intelligence orchestrator
│   ├── google_safe_browsing.py     # Google Safe Browsing API v4 client
│   ├── urlhaus.py                  # URLhaus API v1 client
│   └── virustotal.py               # VirusTotal API v3 client
├── components/
│   ├── common.py                   # Shared UI helpers, theme tokens & awareness box
│   ├── sidebar.py                  # Collapsible sidebar navigation
│   ├── dashboard.py                # Real-time DB analytics dashboard
│   ├── link_scanner.py             # UPI Link scanner UI
│   ├── qr_scanner.py               # QR Code scanner UI
│   ├── scan_history.py             # Paginated, filterable scan history & CSV export
│   ├── fraud_reports.py            # Fraud report submission & log
│   ├── security_insights.py        # Live analytics & scam awareness guides
│   ├── settings.py                 # Language, theme, profile & password settings
│   └── help_support.py             # User guide, risk legend & FAQs
├── utils/
│   ├── translations.py             # English, Telugu & Hindi translations
│   └── validators.py               # Email, password, URL, UPI & image validators
└── data/
    ├── datasets/                   # Place labelled CSV datasets here
    └── evidence/                   # Safely stored report evidence images
```

---

## 6. Installation & Setup
1. **Navigate to the project folder:**
   ```powershell
   cd "c:\Users\karuna\OneDrive\Desktop\UPI Shield"
   ```
2. **Install required dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```
3. **Configure environment variables (optional for external Threat Intel APIs):**
   Copy `.env.example` to `.env` and add your keys if available:
   - `GOOGLE_SAFE_BROWSING_API_KEY`
   - `URLHAUS_AUTH_KEY`
   - `VIRUSTOTAL_API_KEY`
   - `THREAT_INTEL_TIMEOUT_SECONDS=6`
   - `THREAT_INTEL_CACHE_TTL_SECONDS=900`

   *(If keys are left blank, UPI Shield operates using local rule-based analysis and clearly marks external APIs as unconfigured.)*

4. **(Optional) Train the ML Classifier:**
   Place a labelled CSV (`url`, `label` columns with `0` = legitimate, `1` = phishing/fraud) at `data/datasets/url_fraud_dataset.csv` and run:
   ```powershell
   python ml/train_model.py
   ```

---

## 7. Database Information
- Uses local SQLite (`data/upi_shield.db`) initialized automatically on startup via `init_db()`.
- Tables: `users`, `scan_history` (with composite indexes on `(user_id, scanned_at)`, `(user_id, scan_type)`, and `(user_id, risk_level)`), `fraud_reports`, and `threat_intel_cache`.
- Foreign keys (`ON DELETE CASCADE`) and parameterized queries are enforced throughout.

---

## 8. How to Run the Application
```powershell
cd "c:\Users\karuna\OneDrive\Desktop\UPI Shield"
python -m streamlit run app.py
```

---

## 9. How the Fraud Detection Workflow Works
1. **Input Validation:** Submitted URLs/UPI URIs are normalized safely without opening them; uploaded QR images are validated via size/format/PIL checks.
2. **Extraction & Parsing:** HTTP/HTTPS URLs are decomposed into scheme, domain, subdomain, query, and lexical features; QR images are decoded via OpenCV and `upi://` parameters (`pa`, `pn`, `am`, `cu`, `tn`, `tr`) are extracted.
3. **Multi-Layer Assessment:**
   - **Rule-Based Engine:** Evaluates structural, lookalike, shortener, IP-host, keyword, and UPI parameter anomalies.
   - **Threat Intelligence (if configured):** Queries Google Safe Browsing, URLhaus, and VirusTotal for HTTP/HTTPS URLs with SQLite caching.
   - **ML Classifier (if trained):** Adds Random Forest probability scoring.
4. **Scoring & Explainability:** Deduplicated findings produce a `0–100` score (`Low Risk`, `Medium Risk`, `High Risk`), localized alert banner, passed/unavailable check breakdown, and safety recommendations, then save privately to `scan_history`.

---

## 10. Limitations & Future Scope
- Static URL analysis does not fetch live webpage content (for SSRF safety).
- Valid UPI ID syntax or QR structure does not verify the real-world bank account holder's identity without an official PSP/NPCI verification API.
- ML classification remains pending until a labelled dataset is provided and trained.
- Future scope: Official PSP handle verification APIs, automated phishing domain feed syncing, and mobile companion integration.
