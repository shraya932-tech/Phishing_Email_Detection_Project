from flask import Flask, render_template, request, jsonify, send_from_directory, session, redirect, url_for, g
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
import pickle
import json
import os
import re
from urllib.parse import urlparse
import sys
import subprocess
import sqlite3
import tempfile
import time
from collections import Counter

try:
    from langdetect import detect as langdetect_detect
except Exception:
    langdetect_detect = None

try:
    from deep_translator import GoogleTranslator
except Exception:
    GoogleTranslator = None

try:
    from PIL import Image
    import numpy as np
    import cv2
    import easyocr
    import imagehash
    from pyzbar.pyzbar import decode as pyzbar_decode
    image_intel_available = True
except Exception:
    image_intel_available = False

try:
    import textstat
    textstat_available = True
except Exception:
    textstat_available = False

# Import advanced modules
try:
    from language_support import LanguageSupport
    language_support_available = True
except Exception:
    language_support_available = False

try:
    from image_detection import ImagePhishingDetector
    image_detection_available = True
except Exception:
    image_detection_available = False

# new utils
try:
    from utils.image_analysis import analyze_images
    from utils.language_detection import detect_language
    from utils.translation import translate_text
    utils_available = True
except Exception:
    utils_available = False

# API/security configuration
def _is_truthy(value):
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv_env(name, default=None):
    raw = os.environ.get(name, "")
    if raw.strip():
        return [item.strip() for item in raw.split(",") if item.strip()]
    return list(default or [])


VALID_API_KEYS = _parse_csv_env("API_KEYS", default=[])
APP_SECRET = os.environ.get("APP_SECRET")
if not APP_SECRET:
    APP_SECRET = os.urandom(32).hex()

ALLOWED_CORS_ORIGINS = _parse_csv_env(
    "ALLOWED_CORS_ORIGINS",
    default=[
        "http://127.0.0.1:5000",
        "http://localhost:5000",
        "https://mail.google.com",
        "https://outlook.live.com",
        "https://outlook.office.com",
        "chrome-extension://*",
    ],
)
ALLOW_LOCAL_API_WITHOUT_KEY = _is_truthy(os.environ.get("ALLOW_LOCAL_API_WITHOUT_KEY", "false"))
try:
    API_RATE_LIMIT_PER_MINUTE = max(1, int(os.environ.get("API_RATE_LIMIT_PER_MINUTE", "180")))
except ValueError:
    API_RATE_LIMIT_PER_MINUTE = 180
_api_request_log = {}

app = Flask(__name__)
app.secret_key = APP_SECRET
# Enable CORS for plugin API routes
CORS(
    app,
    resources={
        r"/api/*": {
            "origins": ALLOWED_CORS_ORIGINS,
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization", "X-API-Key"],
        }
    },
)


@app.errorhandler(Exception)
def handle_unexpected_exception(exc):
    # Preserve explicit HTTP responses like 404/405.
    if isinstance(exc, HTTPException):
        return exc

    app.logger.exception(f"Unhandled exception on {request.path}: {exc}")

    # Keep API responses machine-readable.
    if request.path.startswith("/api/"):
        return jsonify({"status": "error", "message": "Unexpected server error"}), 500

    current_lang = session.get('app_language', 'english') or 'english'
    lang = LANGUAGES.get(current_lang.lower(), LANGUAGES.get('english', {}))
    fallback_prediction = {
        "result": "Analysis failed due to an unexpected server error. Please try again.",
        "is_phishing": None,
        "final_risk_level": "Unknown",
        "warnings": ["Internal error occurred while processing this request."],
        "email_risk_score": 0.0,
        "url_risk_score": 0.0,
        "ocr_risk_score": 0.0,
        "final_risk": 0.0,
        "attack_type": "Unknown",
        "url_analysis": {"url_details": [], "suspicious_urls": [], "manual_url": None},
        "brand_analysis": {"flagged_impersonations": []},
        "psych_analysis": {"psychological_score": 0.0, "psychological_level": "Low", "trigger_categories": {}},
        "writing_analysis": {"readability_score": None, "exclamation_count": 0, "capital_ratio": 0.0, "grammar_pattern_risk": 0.0},
        "highlight_keywords": [],
        "translation_enabled": False,
        "image_enabled": False,
    }
    return render_template(
        'index.html',
        prediction=fallback_prediction,
        selected_app_lang=current_lang,
        selected_target_language='en',
        translation_languages=TRANSLATION_LANGUAGES,
        sender_value=request.form.get('sender', ''),
        manual_url_value=request.form.get('manual_url', ''),
        lang=lang
    ), 200

DB_PATH = os.path.join(os.path.dirname(__file__), "predictions.db")


def get_translation_languages():
    """Build dynamic language code -> display name map for translation dropdown."""
    fallback = {
        "en": "English",
        "hi": "Hindi",
        "kn": "Kannada",
        "ta": "Tamil",
        "te": "Telugu",
        "fr": "French",
        "de": "German",
        "es": "Spanish",
        "zh-CN": "Chinese (Simplified)",
        "ar": "Arabic",
    }
    if GoogleTranslator is None:
        return fallback

    try:
        supported = GoogleTranslator().get_supported_languages(as_dict=True)
        # deep-translator returns {name: code}; convert to {code: Name}
        code_to_name = {}
        for lang_name, lang_code in supported.items():
            code_to_name[str(lang_code)] = str(lang_name).title()
        if "en" not in code_to_name:
            code_to_name["en"] = "English"
        return dict(sorted(code_to_name.items(), key=lambda item: item[1]))
    except Exception:
        return fallback


TRANSLATION_LANGUAGES = get_translation_languages()

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_text TEXT NOT NULL,
            is_phishing INTEGER,
            ml_probability REAL,
            rule_score REAL,
            combined_score REAL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS analysis_metadata (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            prediction_id INTEGER NOT NULL,
            sender_domain TEXT,
            extracted_urls TEXT,
            url_risk_score REAL,
            impersonated_brands TEXT,
            psychological_categories TEXT,
            attack_type TEXT,
            suspicious_keywords TEXT,
            final_risk REAL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(prediction_id) REFERENCES predictions(id)
        )
        """
    )
    db.commit()

with app.app_context():
    init_db()

model_path = os.path.join("model", "phishing_model.pkl")
vectorizer_path = os.path.join("model", "vectorizer.pkl")

# If model files are missing, try to train automatically (best-effort)
if not (os.path.exists(model_path) and os.path.exists(vectorizer_path)):
    try:
        app.logger.info("Model files missing. Running training script...")
        subprocess.check_call([sys.executable, "train_model.py"])
    except Exception as e:
        app.logger.warning(f"Auto-train failed: {e}")

if os.path.exists(model_path) and os.path.exists(vectorizer_path):
    try:
        model = pickle.load(open(model_path, "rb"))
        vectorizer = pickle.load(open(vectorizer_path, "rb"))
    except Exception as e:
        app.logger.warning(f"Model load failed: {e}")
        model = None
        vectorizer = None
else:
    model = None
    vectorizer = None

# Initialize advanced modules
language_support = LanguageSupport() if language_support_available else None
image_detector = ImagePhishingDetector() if image_detection_available else None

# Load language dictionaries (for UI text)
LANGUAGES = {}
try:
    langs_path = os.path.join('static', 'languages.json')
    if os.path.exists(langs_path):
        with open(langs_path, 'r', encoding='utf-8') as f:
            LANGUAGES = json.load(f)
except Exception:
    LANGUAGES = {}

# Suspicious keywords commonly found in phishing emails
SUSPICIOUS_KEYWORDS = [
    'urgent', 'verify', 'account suspended', 'click here', 'confirm identity',
    'update password', 'validate', 'reactivate', 'unlock account', 'unusual activity',
    'suspicious activity', 'action required', 'immediately', 'expire', 'restricted',
    'locked', 'at risk', 'claims', 'award', 'winner', 'congratulations',
    'prize', 'refund', 're-activate', 'confirm', 'click link'
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly"
}

BRAND_DOMAINS = {
    "bank": ["bank.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com"],
    "google": ["google.com", "gmail.com"],
    "government": [".gov"]
}

PSYCHOLOGICAL_CATEGORIES = {
    "urgency": ["act now", "immediately", "urgent", "expire"],
    "reward": ["winner", "lottery", "prize", "congratulations"],
    "fear": ["account suspended", "legal action", "penalty"],
    "authority": ["security department", "admin team", "government notice"]
}

INVOICE_KEYWORDS = ["invoice", "wire transfer", "payment due", "vendor", "accounts payable"]
ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg"}


def _get_client_ip():
    forwarded_for = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return (request.remote_addr or "").strip()


def _is_local_client(client_ip):
    return client_ip in {"127.0.0.1", "::1", "localhost"} or client_ip.startswith("127.")


def _extract_api_key():
    direct = (request.headers.get("X-API-Key") or "").strip()
    if direct:
        return direct
    auth = (request.headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _is_rate_limited(client_ip):
    now = time.time()
    recent = [ts for ts in _api_request_log.get(client_ip, []) if now - ts < 60]
    if len(recent) >= API_RATE_LIMIT_PER_MINUTE:
        _api_request_log[client_ip] = recent
        return True
    recent.append(now)
    _api_request_log[client_ip] = recent
    return False


@app.before_request
def enforce_api_security():
    if not request.path.startswith("/api/"):
        return None

    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return jsonify({"error": "Too many requests. Please retry in a minute."}), 429

    if ALLOW_LOCAL_API_WITHOUT_KEY and _is_local_client(client_ip):
        return None

    api_key = _extract_api_key()
    if not VALID_API_KEYS:
        return jsonify({"error": "API auth is not configured. Set API_KEYS environment variable."}), 503
    if not api_key or api_key not in VALID_API_KEYS:
        return jsonify({"error": "Unauthorized"}), 401
    return None
LOGO_DIR = os.path.join("static", "official_logos")
OFFICIAL_LOGO_FILES = ["paypal.png", "amazon.png", "bank.png", "microsoft.png"]
LOGO_HASH_THRESHOLD = 10
_easyocr_reader = None


def _file_ext(filename):
    if not filename or "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1].strip().lower()


def get_easyocr_reader():
    global _easyocr_reader
    if _easyocr_reader is None and image_intel_available:
        _easyocr_reader = easyocr.Reader(['en', 'es', 'fr', 'de', 'it', 'pt'], gpu=False)
    return _easyocr_reader


def load_official_logo_hashes():
    hashes = {}
    try:
        os.makedirs(LOGO_DIR, exist_ok=True)
        for filename in OFFICIAL_LOGO_FILES:
            logo_path = os.path.join(LOGO_DIR, filename)
            if os.path.exists(logo_path):
                with Image.open(logo_path) as logo_img:
                    hashes[filename.rsplit(".", 1)[0]] = imagehash.phash(logo_img.convert("RGB"))
    except Exception:
        pass
    return hashes


OFFICIAL_LOGO_HASHES = load_official_logo_hashes()


def contains_suspicious_url(value):
    normalized, err = normalize_url(value)
    if err or not normalized:
        return False
    parsed = urlparse(normalized)
    host = (parsed.netloc or "").split("@")[-1].split(":")[0].lower()
    if bool(re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', host)):
        return True
    if host in URL_SHORTENERS:
        return True
    if "@" in normalized:
        return True
    if any(token in normalized.lower() for token in ("login", "verify", "secure", "update", "account", "bank", "confirm")):
        return True
    return False


def analyze_image_threat_intelligence(image_file):
    """
    Image threat pipeline:
    - EasyOCR text extraction
    - QR phishing detection
    - Logo impersonation (perceptual hash)
    - Visual aggression detection
    """
    default = {
        "extracted_text": None,
        "qr_detected": False,
        "qr_data": None,
        "qr_phishing_detected": False,
        "logo_impersonation_detected": False,
        "logo_match": None,
        "logo_distance": None,
        "visual_aggression_detected": False,
        "visual_metrics": {},
        "detected_threats": [],
        "image_risk_score": 0.0,
        "image_risk_percent": 0.0,
        "image_error": None,
    }
    if not image_file or not getattr(image_file, "filename", ""):
        return default

    ext = _file_ext(image_file.filename)
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        default["image_error"] = "Invalid image type. Allowed types: png, jpg, jpeg."
        return default

    if not image_intel_available:
        default["image_error"] = "Image intelligence dependencies are not available."
        return default

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=f".{ext}") as tmp:
            temp_path = tmp.name
            image_file.save(temp_path)

        # 1) EasyOCR extraction
        extracted_text = ""
        try:
            reader = get_easyocr_reader()
            ocr_result = reader.readtext(temp_path)
            extracted_text = " ".join([str(part[1]).strip() for part in ocr_result if len(part) > 1 and str(part[1]).strip()])
        except Exception:
            extracted_text = ""
        default["extracted_text"] = extracted_text or "No text detected in image."

        # 2) QR phishing detection
        try:
            qr_items = pyzbar_decode(Image.open(temp_path))
            if qr_items:
                default["qr_detected"] = True
                decoded_value = (qr_items[0].data.decode("utf-8", errors="ignore") or "").strip()
                default["qr_data"] = decoded_value
                if contains_suspicious_url(decoded_value):
                    default["qr_phishing_detected"] = True
                    default["detected_threats"].append("QR Phishing Detected")
        except Exception:
            pass

        # 3) Logo impersonation detection
        try:
            with Image.open(temp_path) as uploaded_img:
                uploaded_hash = imagehash.phash(uploaded_img.convert("RGB"))
            best_match = None
            best_distance = None
            for brand_name, logo_hash in OFFICIAL_LOGO_HASHES.items():
                distance = uploaded_hash - logo_hash
                if best_distance is None or distance < best_distance:
                    best_distance = distance
                    best_match = brand_name
            if best_distance is not None and best_distance <= LOGO_HASH_THRESHOLD:
                default["logo_impersonation_detected"] = True
                default["logo_match"] = best_match
                default["logo_distance"] = int(best_distance)
                default["detected_threats"].append("Possible Brand Impersonation")
        except Exception:
            pass

        # 4) Visual aggression detection
        try:
            img_bgr = cv2.imread(temp_path)
            if img_bgr is not None:
                img_rgb = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB)
                red_ratio = float(np.mean(img_rgb[:, :, 0])) / max(1.0, float(np.mean(img_rgb)))
                gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
                brightness = float(np.mean(gray))
                contrast = float(np.std(gray))
                default["visual_metrics"] = {
                    "red_ratio": round(red_ratio, 3),
                    "brightness": round(brightness, 2),
                    "contrast": round(contrast, 2),
                }
                if red_ratio > 1.2 or brightness > 210 or contrast > 75:
                    default["visual_aggression_detected"] = True
                    default["detected_threats"].append("Aggressive Visual Design Pattern")
        except Exception:
            pass

        # Text threat indicator
        extracted_lower = (default["extracted_text"] or "").lower()
        suspicious_hits = [k for k in SUSPICIOUS_KEYWORDS if k in extracted_lower]
        if suspicious_hits:
            default["detected_threats"].append("Suspicious text in image")
        default["suspicious_text_hits"] = suspicious_hits

        # 5) Weighted image risk scoring
        risk_points = 0
        if default["qr_phishing_detected"]:
            risk_points += 40
        if default["logo_impersonation_detected"]:
            risk_points += 30
        if suspicious_hits:
            risk_points += 20
        if default["visual_aggression_detected"]:
            risk_points += 10
        risk_points = min(100, risk_points)
        default["image_risk_percent"] = float(risk_points)
        default["image_risk_score"] = round(risk_points / 100.0, 3)
        return default
    except Exception as exc:
        app.logger.exception(f"Image Threat Intelligence failed: {exc}")
        default["image_error"] = f"Image analysis failed: {exc}"
        return default
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass


def extract_sender_domain(sender_value, email_text):
    """Extract sender domain from explicit sender input or inline From/email patterns."""
    sender_value = (sender_value or "").strip()
    email_match = re.search(r'([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))', sender_value)
    if email_match:
        return email_match.group(2).lower()

    inline_match = re.search(r'from:\s*.*?([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))', email_text or "", re.IGNORECASE)
    if inline_match:
        return inline_match.group(2).lower()

    fallback_match = re.search(r'([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))', email_text or "")
    if fallback_match:
        return fallback_match.group(2).lower()
    return None


def extract_urls_from_email(email_text):
    return re.findall(r'https?://\S+|www\.\S+', email_text or "", flags=re.IGNORECASE)


def normalize_url(url_value):
    raw = (url_value or "").strip()
    if not raw:
        return None, "No URL provided."
    normalized = raw
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', normalized):
        normalized = f"http://{normalized}"

    try:
        parsed = urlparse(normalized)
        host = parsed.netloc.split("@")[-1].split(":")[0].strip()
        if not parsed.scheme or not host or ("." not in host and not re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', host)):
            return None, "Manual URL is invalid."
    except Exception:
        return None, "Manual URL is invalid."
    return normalized, None


def analyze_url_risk(email_text, manual_url=None):
    auto_urls = extract_urls_from_email(email_text)
    manual_normalized, manual_error = normalize_url(manual_url) if (manual_url or "").strip() else (None, None)

    collected = list(auto_urls)
    if manual_normalized:
        collected.append(manual_normalized)

    deduped_urls = []
    seen = set()
    for item in collected:
        normalized_item, _ = normalize_url(item)
        if normalized_item and normalized_item.lower() not in seen:
            seen.add(normalized_item.lower())
            deduped_urls.append(normalized_item)

    suspicious_keywords = {"login", "verify", "update", "secure", "bank", "free", "account", "confirm"}
    url_details = []
    suspicious_urls = []

    for url in deduped_urls:
        score = 0
        indicators = []
        try:
            parsed = urlparse(url)
            host = (parsed.netloc or "").split("@")[-1].split(":")[0].lower()
            host_parts = [p for p in host.split(".") if p]
            dot_count = host.count(".")
            is_ip = bool(re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', host))
            subdomain_count = 0 if is_ip else max(0, len(host_parts) - 2)
            has_at_symbol = "@" in url
            uses_https = parsed.scheme.lower() == "https"
            url_lower = url.lower()
            keyword_hits = [kw for kw in suspicious_keywords if kw in url_lower]
            is_shortener = host in URL_SHORTENERS

            if len(url) > 75:
                score += 15
                indicators.append("Long URL")
            if len(url) > 120:
                score += 10
                indicators.append("Very long URL")
            if dot_count >= 3:
                score += 10
                indicators.append("Many dots in domain")
            if is_ip:
                score += 20
                indicators.append("IP address used as domain")
            if subdomain_count >= 2:
                score += 15
                indicators.append("Multiple subdomains")
            if has_at_symbol:
                score += 15
                indicators.append("@ symbol in URL")
            if not uses_https:
                score += 10
                indicators.append("No HTTPS")
            if keyword_hits:
                score += min(20, len(keyword_hits) * 5)
                indicators.append(f"Suspicious words: {', '.join(keyword_hits)}")
            if is_shortener:
                score += 15
                indicators.append("URL shortener detected")

            score = min(100, score)
            if score >= 50:
                suspicious_urls.append(url)

            url_details.append({
                "url": url,
                "domain": host,
                "url_length": len(url),
                "dot_count": dot_count,
                "is_ip_address": is_ip,
                "subdomain_count": subdomain_count,
                "has_at_symbol": has_at_symbol,
                "uses_https": uses_https,
                "suspicious_keyword_hits": keyword_hits,
                "score_percent": score,
                "score": round(score / 100.0, 3),
                "indicators": indicators
            })
        except Exception:
            url_details.append({
                "url": url,
                "domain": "",
                "url_length": len(url),
                "dot_count": 0,
                "is_ip_address": False,
                "subdomain_count": 0,
                "has_at_symbol": "@" in url,
                "uses_https": url.lower().startswith("https://"),
                "suspicious_keyword_hits": [],
                "score_percent": 0,
                "score": 0.0,
                "indicators": ["URL parsing issue"]
            })

    highest_risk_percent = max((item["score_percent"] for item in url_details), default=0)
    return {
        "urls": deduped_urls,
        "auto_extracted_urls": auto_urls,
        "manual_url": manual_normalized,
        "manual_url_error": manual_error,
        "url_details": url_details,
        "suspicious_urls": suspicious_urls,
        "url_risk_score": round(highest_risk_percent / 100.0, 3),
        "url_risk_score_percent": round(float(highest_risk_percent), 2)
    }


def analyze_brand_impersonation(email_text, sender_domain):
    text_lower = (email_text or "").lower()
    mentioned_brands = [brand for brand in BRAND_DOMAINS if brand in text_lower]
    flagged = []

    for brand in mentioned_brands:
        official_domains = BRAND_DOMAINS.get(brand, [])
        if not sender_domain:
            continue
        match_ok = any(
            (official.startswith(".") and sender_domain.endswith(official)) or
            (official in sender_domain)
            for official in official_domains
        )
        if not match_ok:
            flagged.append({
                "brand": brand,
                "sender_domain": sender_domain,
                "official_domains": official_domains
            })

    risk = round(min(1.0, len(flagged) * 0.5), 3)
    return {
        "mentioned_brands": mentioned_brands,
        "flagged_impersonations": flagged,
        "impersonation_risk": risk
    }


def analyze_psychological_tactics(email_text):
    text_lower = (email_text or "").lower()
    category_hits = {}
    total_hits = 0
    for category, keywords in PSYCHOLOGICAL_CATEGORIES.items():
        hits = [kw for kw in keywords if kw in text_lower]
        if hits:
            category_hits[category] = hits
            total_hits += len(hits)

    score = min(1.0, total_hits * 0.12 + len(category_hits) * 0.08)
    if score >= 0.8:
        level = "Critical"
    elif score >= 0.6:
        level = "High"
    elif score >= 0.3:
        level = "Medium"
    else:
        level = "Low"
    return {
        "psychological_score": round(score, 3),
        "psychological_level": level,
        "trigger_categories": category_hits
    }


def analyze_writing_patterns(email_text):
    text = email_text or ""
    alpha_chars = [ch for ch in text if ch.isalpha()]
    upper_chars = [ch for ch in alpha_chars if ch.isupper()]
    capital_ratio = (len(upper_chars) / len(alpha_chars)) if alpha_chars else 0.0
    exclamation_count = text.count("!")
    readability_score = None

    if textstat_available:
        try:
            readability_score = float(textstat.flesch_reading_ease(text))
        except Exception:
            readability_score = None

    risk = 0.0
    if readability_score is not None and readability_score > 80:
        risk += 0.3
    if exclamation_count > 3:
        risk += min(0.3, exclamation_count * 0.03)
    if capital_ratio > 0.25:
        risk += 0.4

    return {
        "readability_score": round(readability_score, 2) if readability_score is not None else None,
        "exclamation_count": exclamation_count,
        "capital_ratio": round(capital_ratio, 3),
        "grammar_pattern_risk": round(min(1.0, risk), 3)
    }


def classify_attack_type(email_text, psych_analysis, impersonation_analysis, url_analysis):
    text_lower = (email_text or "").lower()
    reward_hits = len(psych_analysis.get("trigger_categories", {}).get("reward", []))
    urgency_hits = len(psych_analysis.get("trigger_categories", {}).get("urgency", []))
    has_link = len(url_analysis.get("urls", [])) > 0
    has_bank_impersonation = any(item.get("brand") == "bank" for item in impersonation_analysis.get("flagged_impersonations", []))

    if reward_hits >= 2:
        return "Lottery Scam"
    if has_bank_impersonation:
        return "Banking Phishing"
    if urgency_hits > 0 and has_link:
        return "Credential Harvesting"
    if any(keyword in text_lower for keyword in INVOICE_KEYWORDS):
        return "Business Email Compromise"
    return "Generic Phishing"


def compute_final_risk(ml_score, rule_score, url_risk, psych_score, impersonation_risk, image_risk=0.0):
    final = (
        (ml_score * 0.35) +
        (rule_score * 0.15) +
        (url_risk * 0.15) +
        (psych_score * 0.15) +
        (impersonation_risk * 0.1) +
        (image_risk * 0.1)
    )
    final = max(0.0, min(1.0, final))
    pct = final * 100
    if pct < 30:
        label = "Safe"
    elif pct < 60:
        label = "Medium"
    elif pct < 85:
        label = "High"
    else:
        label = "Critical"
    return round(final, 4), label


def safe_run(default_value, fn, *args, **kwargs):
    """Run analysis helpers safely so optional modules never crash the request."""
    try:
        return fn(*args, **kwargs)
    except Exception:
        return default_value


def run_advanced_analysis(email_text, sender_domain, manual_url=None):
    """Run all enterprise analysis modules with independent fault isolation."""
    url_analysis = safe_run(
        {"urls": [], "url_details": [], "suspicious_urls": [], "url_risk_score": 0.0},
        analyze_url_risk,
        email_text,
        manual_url,
    )
    brand_analysis = safe_run(
        {"mentioned_brands": [], "flagged_impersonations": [], "impersonation_risk": 0.0},
        analyze_brand_impersonation,
        email_text,
        sender_domain,
    )
    psych_analysis = safe_run(
        {"psychological_score": 0.0, "psychological_level": "Low", "trigger_categories": {}},
        analyze_psychological_tactics,
        email_text,
    )
    writing_analysis = safe_run(
        {"readability_score": None, "exclamation_count": 0, "capital_ratio": 0.0, "grammar_pattern_risk": 0.0},
        analyze_writing_patterns,
        email_text,
    )
    attack_type = safe_run("Generic Phishing", classify_attack_type, email_text, psych_analysis, brand_analysis, url_analysis)
    return {
        "url_analysis": url_analysis,
        "brand_analysis": brand_analysis,
        "psych_analysis": psych_analysis,
        "writing_analysis": writing_analysis,
        "attack_type": attack_type,
    }


def build_highlight_keywords(detected_keywords):
    """Unify keyword highlighting across suspicious/rule/psych/invoice/brand triggers."""
    all_keywords = list(SUSPICIOUS_KEYWORDS)
    for items in PSYCHOLOGICAL_CATEGORIES.values():
        all_keywords.extend(items)
    all_keywords.extend(INVOICE_KEYWORDS)
    all_keywords.extend(list(BRAND_DOMAINS.keys()))
    if detected_keywords:
        all_keywords.extend(detected_keywords)
    return list(dict.fromkeys([str(k).strip() for k in all_keywords if str(k).strip()]))


def persist_metadata(
    prediction_id,
    sender_domain,
    url_analysis,
    brand_analysis,
    psych_analysis,
    attack_type,
    suspicious_keywords,
    final_risk
):
    """Persist enterprise analysis metadata for dashboard aggregations."""
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            '''
            INSERT INTO analysis_metadata
            (prediction_id, sender_domain, extracted_urls, url_risk_score, impersonated_brands, psychological_categories, attack_type, suspicious_keywords, final_risk)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (
                prediction_id,
                sender_domain,
                json.dumps((url_analysis or {}).get("urls", [])),
                float((url_analysis or {}).get("url_risk_score", 0.0)),
                json.dumps([item.get("brand") for item in (brand_analysis or {}).get("flagged_impersonations", [])]),
                json.dumps((psych_analysis or {}).get("trigger_categories", {})),
                attack_type or "Generic Phishing",
                json.dumps(suspicious_keywords or []),
                float(final_risk or 0.0),
            )
        )
    except Exception:
        pass

def detect_urls(text):
    """Check if email contains URLs"""
    url_pattern = r'https?://\S+|www\.\S+'
    urls = re.findall(url_pattern, text)
    return len(urls) > 0, len(urls)

def count_exclamation_marks(text):
    """Count excessive exclamation marks"""
    return text.count('!')

def check_suspicious_keywords(text):
    """Check for suspicious keywords"""
    text_lower = text.lower()
    found_keywords = []
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in text_lower:
            found_keywords.append(keyword)
    return len(found_keywords) > 0, len(found_keywords), found_keywords

def rule_based_score(text):
    """
    Calculate rule-based phishing score (0.0 to 1.0)
    Returns combined score based on multiple heuristics
    """
    score = 0.0
    
    # Check for suspicious keywords (max 0.3)
    has_keywords, keyword_count, keywords = check_suspicious_keywords(text)
    if has_keywords:
        score += min(0.3, keyword_count * 0.1)
    
    # Check for URLs (max 0.2)
    has_url, url_count = detect_urls(text)
    if has_url:
        score += min(0.2, url_count * 0.1)
    
    # Check for excessive exclamation marks (max 0.1)
    exclamation_count = count_exclamation_marks(text)
    if exclamation_count > 3:
        score += min(0.1, (exclamation_count - 3) * 0.02)
    
    # Check for urgency indicators (max 0.2)
    urgency_keywords = ['urgent', 'immediately', 'action required', 'asap', 'now']
    urgency_count = sum(1 for keyword in urgency_keywords if keyword in text.lower())
    if urgency_count > 0:
        score += min(0.2, urgency_count * 0.1)
    
    return score

def combine_predictions(ml_prob, rule_score):
    """
    Combine ML model probability and rule-based score
    ML prediction: 70% weight
    Rule-based score: 30% weight
    """
    combined_score = (ml_prob * 0.7) + (rule_score * 0.3)
    return combined_score

@app.route('/')
def home():
    # Determine current UI language from session (default to english)
    current_lang = session.get('app_language', 'english') or 'english'
    lang = LANGUAGES.get(current_lang.lower(), LANGUAGES.get('english', {}))
    return render_template(
        'index.html',
        current_lang=current_lang,
        selected_target_language='en',
        translation_languages=TRANSLATION_LANGUAGES,
        sender_value='',
        manual_url_value='',
        lang=lang
    )

@app.route('/predict_v3', methods=['POST'])
def predict_v3():
    # Read inputs
    email_text = request.form.get('email', '').strip()
    enable_translation = request.form.get('enable_translation') == 'on'
    enable_image_analysis = request.form.get('enable_image') == 'on'
    # Support both legacy name 'translation_target' and new name 'translate_to'
    selected_translate = request.form.get('translate_to') or request.form.get('translation_target') or 'en'
    # Do NOT update UI language here (handled by /set-language)
    # Resolve current language from session
    current_lang = session.get('app_language', 'english') or 'english'
    lang = LANGUAGES.get(current_lang.lower(), LANGUAGES.get('english', {}))

    # Process uploaded images (if any)
    images = request.files.getlist('images') if 'images' in request.files else []
    image_result = None
    if enable_image_analysis and utils_available and images:
        try:
            image_result = analyze_images(images)
        except Exception:
            image_result = None

    # Build combined text for analysis
    combined_text = email_text
    if image_result and image_result.get('combined_image_text'):
        combined_text = combined_text + '\n' + image_result.get('combined_image_text')

    is_phishing = None
    ml_probability = None
    rule_score = None
    combined_score = None

    if model and vectorizer:
        # ML prediction using combined text
        transformed_text = vectorizer.transform([combined_text])
        ml_prediction = model.predict(transformed_text)[0]
        ml_probability = float(model.predict_proba(transformed_text)[0][1])

        # Rule-based
        rule_score = rule_based_score(combined_text)

        # Combined ML+rule
        combined_score = combine_predictions(ml_probability, rule_score)

        final_prediction = 1 if combined_score >= 0.5 else 0
        is_phishing = final_prediction == 1
        result = "⚠️ PHISHING EMAIL DETECTED" if is_phishing else "✅ LEGITIMATE EMAIL"

        details = {
            'result': result,
            'is_phishing': is_phishing,
            'ml_probability': f"{ml_probability*100:.2f}%",
            'rule_score': f"{rule_score*100:.2f}%",
            'combined_score': f"{combined_score*100:.2f}%",
            'confidence': "High" if combined_score > 0.75 or combined_score < 0.25 else "Medium"
        }

        # Language detection & translation
        detected_lang = None
        translated_text = None
        if enable_translation and utils_available:
            try:
                detected_lang = detect_language(combined_text) or None
                # Only translate when requested and when detected language differs from target
                if detected_lang and selected_translate and detected_lang != selected_translate:
                    translated_text = translate_text(combined_text, target=selected_translate)
                    # Normalize translator output: prefer .text if present, avoid tuples
                    if hasattr(translated_text, 'text'):
                        translated_text = translated_text.text
                    # If translator returned a tuple/list, take first element
                    if isinstance(translated_text, (tuple, list)):
                        translated_text = translated_text[0] if translated_text else None
                    if translated_text is not None:
                        translated_text = str(translated_text)
            except Exception:
                detected_lang = None
        details['detected_language'] = detected_lang
        details['translated_text'] = translated_text

        # Image analysis
        if enable_image_analysis and image_result:
            details['image_analysis'] = image_result
            details['image_risk_score'] = f"{image_result.get('overall_image_risk', 0.0):.2f}"
        else:
            details['image_analysis'] = None
            details['image_risk_score'] = None

        sender_domain = extract_sender_domain(request.form.get('sender', '').strip(), combined_text)
        advanced = run_advanced_analysis(combined_text, sender_domain)
        details['sender_domain'] = sender_domain
        details['url_analysis'] = advanced["url_analysis"]
        details['brand_analysis'] = advanced["brand_analysis"]
        details['psych_analysis'] = advanced["psych_analysis"]
        details['writing_analysis'] = advanced["writing_analysis"]
        details['attack_type'] = advanced["attack_type"]

        # Rule-based warnings
        has_keywords, keyword_count, keywords = check_suspicious_keywords(combined_text)
        has_url, url_count = detect_urls(combined_text)
        exclamation_count = count_exclamation_marks(combined_text)
        details['warnings'] = []
        if has_keywords:
            details['warnings'].append(f"Found {keyword_count} suspicious keyword(s): {', '.join(keywords[:5])}")
        if has_url:
            details['warnings'].append(f"Contains {url_count} URL(s)")
        if exclamation_count > 3:
            details['warnings'].append(f"Excessive exclamation marks ({exclamation_count} found)")
        if not details['warnings']:
            details['warnings'] = None
        details['highlight_keywords'] = build_highlight_keywords(keywords)

        final_risk, final_risk_level = compute_final_risk(
            ml_probability or 0.0,
            rule_score or 0.0,
            details['url_analysis'].get("url_risk_score", 0.0),
            details['psych_analysis'].get("psychological_score", 0.0),
            details['brand_analysis'].get("impersonation_risk", 0.0),
            float(details.get('image_risk_score') or 0.0),
        )
        details['final_risk'] = round(final_risk * 100, 2)
        details['final_risk_level'] = final_risk_level

    else:
        result = "Model not trained yet. Please run train_model.py first."
        details = {'result': result, 'is_phishing': None}
        details['url_analysis'] = {"urls": [], "url_details": [], "suspicious_urls": [], "url_risk_score": 0.0}
        details['brand_analysis'] = {"mentioned_brands": [], "flagged_impersonations": [], "impersonation_risk": 0.0}
        details['psych_analysis'] = {"psychological_score": 0.0, "psychological_level": "Low", "trigger_categories": {}}
        details['writing_analysis'] = {"readability_score": None, "exclamation_count": 0, "capital_ratio": 0.0, "grammar_pattern_risk": 0.0}
        details['attack_type'] = "Generic Phishing"
        details['highlight_keywords'] = build_highlight_keywords([])
        details['final_risk'] = 0.0
        details['final_risk_level'] = "Safe"
        sender_domain = extract_sender_domain(request.form.get('sender', '').strip(), combined_text)

    # Insert prediction into database
    db = get_db()
    cursor = db.cursor()
    cursor.execute('''
        INSERT INTO predictions (email_text, is_phishing, ml_probability, rule_score, combined_score)
        VALUES (?, ?, ?, ?, ?)
    ''', (email_text, is_phishing, ml_probability, rule_score, combined_score))
    prediction_id = cursor.lastrowid
    persist_metadata(
        prediction_id=prediction_id,
        sender_domain=sender_domain,
        url_analysis=details.get('url_analysis', {}),
        brand_analysis=details.get('brand_analysis', {}),
        psych_analysis=details.get('psych_analysis', {}),
        attack_type=details.get('attack_type'),
        suspicious_keywords=keywords if 'keywords' in locals() else [],
        final_risk=float(details.get('final_risk', 0.0)) / 100.0,
    )
    db.commit()

    # Return the prediction result
    return render_template(
        'index.html',
        prediction=details,
        selected_translate=selected_translate,
        selected_target_language=selected_translate,
        translation_languages=TRANSLATION_LANGUAGES,
        selected_app_lang=current_lang,
        sender_value='',
        manual_url_value='',
        lang=lang
    )

@app.route('/api/analyze-email', methods=['POST'])
def api_analyze_email():
    """
    API endpoint for email client plugins (Outlook, Gmail, Apple Mail)
    Accepts JSON with email content and returns analysis results
    """
    try:
        # Get JSON data from request
        data = request.get_json()
        
        # Extract email components
        subject = data.get('subject', '')
        sender = data.get('from', '')
        body = data.get('body', '')
        
        # Combine all text for analysis
        email_text = f"{subject} {sender} {body}".lower()
        
        # Check if model is loaded
        if model and vectorizer:
            # Vectorize the email
            X = vectorizer.transform([email_text])
            
            # Get ML prediction and probability
            ml_probability = float(model.predict_proba(X)[0][1])
            
            # Rule-based prediction
            rule_score = float(rule_based_score(email_text))
            
            # Combined score
            combined_score = float(combine_predictions(ml_probability, rule_score))
            
            # Determine final prediction
            is_phishing = combined_score >= 0.5
            
            # Get warnings
            has_keywords, keyword_count, keywords = check_suspicious_keywords(email_text)
            has_url, url_count = detect_urls(email_text)
            exclamation_count = count_exclamation_marks(email_text)
            
            warnings = []
            if has_keywords:
                warnings.append(f"Found suspicious keywords: {', '.join(keywords[:3])}")
            if has_url:
                warnings.append(f"Contains {url_count} URL(s)")
            if exclamation_count > 3:
                warnings.append(f"Excessive exclamation marks")

            sender_domain = extract_sender_domain(sender, email_text)
            advanced = run_advanced_analysis(email_text, sender_domain)
            final_risk, final_label = compute_final_risk(
                ml_probability,
                rule_score,
                advanced["url_analysis"].get("url_risk_score", 0.0),
                advanced["psych_analysis"].get("psychological_score", 0.0),
                advanced["brand_analysis"].get("impersonation_risk", 0.0),
            )
            
            # Build response
            response = {
                'status': 'success',
                'is_phishing': bool(is_phishing),
                'ml_probability': float(ml_probability),
                'rule_score': float(rule_score),
                'combined_score': float(combined_score),
                'warnings': warnings if warnings else [],
                'message': 'PHISHING DETECTED' if is_phishing else 'LEGITIMATE',
                'confidence': 'High' if combined_score > 0.75 or combined_score < 0.25 else 'Medium',
                'sender_domain': sender_domain,
                'url_analysis': advanced["url_analysis"],
                'brand_analysis': advanced["brand_analysis"],
                'psych_analysis': advanced["psych_analysis"],
                'writing_analysis': advanced["writing_analysis"],
                'attack_type': advanced["attack_type"],
                'final_risk': round(final_risk * 100, 2),
                'final_risk_level': final_label,
                'highlight_keywords': build_highlight_keywords(keywords),
            }
            # Add language and image analysis when available
            if language_support is not None:
                try:
                    detected = language_support.detect_language(email_text)
                    response['detected_language'] = detected
                    if detected != 'en':
                        response['translated_text'] = language_support.translate_to_english(email_text)
                except Exception:
                    response['detected_language'] = None

            if image_detection_available and image_detector is not None:
                try:
                    img_analysis = image_detector.analyze_email_images(email_text)
                    img_score = image_detector.get_image_risk_score(img_analysis)
                    response['image_analysis'] = img_analysis
                    response['image_risk_score'] = float(img_score)
                except Exception:
                    response['image_analysis'] = None
                    response['image_risk_score'] = None
            # Persist API analyses for enterprise dashboard visibility
            db = get_db()
            cursor = db.cursor()
            cursor.execute(
                '''
                INSERT INTO predictions (email_text, is_phishing, ml_probability, rule_score, combined_score)
                VALUES (?, ?, ?, ?, ?)
                ''',
                (email_text[:500], 1 if is_phishing else 0, ml_probability, rule_score, combined_score)
            )
            prediction_id = cursor.lastrowid
            persist_metadata(
                prediction_id=prediction_id,
                sender_domain=sender_domain,
                url_analysis=advanced["url_analysis"],
                brand_analysis=advanced["brand_analysis"],
                psych_analysis=advanced["psych_analysis"],
                attack_type=advanced["attack_type"],
                suspicious_keywords=keywords if has_keywords else [],
                final_risk=final_risk,
            )
            db.commit()
        else:
            response = {
                'status': 'error',
                'message': 'Model not trained. Please run train_model.py first.',
                'is_phishing': None
            }
        
        # Return JSON response
        from flask import jsonify
        return jsonify(response)
        
    except Exception as e:
        from flask import jsonify
        return jsonify({
            'status': 'error',
            'message': f'Error analyzing email: {str(e)}'
        }), 400


@app.route('/api/predict', methods=['POST'])
def api_predict():
    """
    Lightweight /api/predict endpoint used by external plugins.
    Accepts JSON: { "email": "email content" }
    Returns JSON: { prediction: "PHISHING"|"LEGITIMATE", confidence: 0.87, risk_level: "Low|Medium|High|Critical" }
    """
    try:
        data = request.get_json(force=True, silent=True)
        if not data:
            return jsonify({'error': 'Invalid JSON payload'}), 400

        # Accept 'email' or compose from subject/body
        email_text = ''
        if isinstance(data, dict):
            email_text = data.get('email') or ''
            # fallback to subject/body fields if provided
            if not email_text and (data.get('subject') or data.get('body')):
                email_text = f"{data.get('subject','')} {data.get('body','')}"

        email_text = (email_text or '').strip()
        # Basic validation / sanitization: limit size
        if not email_text:
            return jsonify({'error': 'No email content provided'}), 400
        if len(email_text) > 200000:
            email_text = email_text[:200000]

        # Prepare lowercased combined text for heuristics
        combined = email_text.lower()

        if model and vectorizer:
            X = vectorizer.transform([combined])
            ml_prob = float(model.predict_proba(X)[0][1])
            rule_score = rule_based_score(combined)
            combined_score = combine_predictions(ml_prob, rule_score)

            prediction = 'PHISHING' if combined_score >= 0.5 else 'LEGITIMATE'
            confidence = float(combined_score)

            # Legacy risk label from core combined score; enterprise risk is returned as final_risk_level.
            if confidence >= 0.85:
                risk_level = 'Critical'
            elif confidence >= 0.65:
                risk_level = 'High'
            elif confidence >= 0.4:
                risk_level = 'Medium'
            else:
                risk_level = 'Safe'

            has_keywords, _keyword_count, keywords = check_suspicious_keywords(combined)
            has_url, url_count = detect_urls(combined)
            exclamation_count = count_exclamation_marks(combined)
            sender_domain = extract_sender_domain(data.get('from', ''), combined)
            advanced = run_advanced_analysis(combined, sender_domain)
            final_risk, final_risk_level = compute_final_risk(
                ml_prob,
                rule_score,
                advanced["url_analysis"].get("url_risk_score", 0.0),
                advanced["psych_analysis"].get("psychological_score", 0.0),
                advanced["brand_analysis"].get("impersonation_risk", 0.0),
            )

            explanation_parts = []
            if has_keywords:
                explanation_parts.append("Suspicious language detected.")
            if has_url:
                explanation_parts.append(f"Contains {url_count} URL(s).")
            if exclamation_count > 3:
                explanation_parts.append("Excessive urgency punctuation.")
            if not explanation_parts:
                explanation_parts.append("No strong phishing indicators found.")

            # Log plugin-side analysis requests in existing predictions table.
            db = get_db()
            cursor = db.cursor()
            cursor.execute(
                '''
                INSERT INTO predictions (email_text, is_phishing, ml_probability, rule_score, combined_score)
                VALUES (?, ?, ?, ?, ?)
                ''',
                (email_text[:500], 1 if prediction == 'PHISHING' else 0, ml_prob, rule_score, combined_score)
            )
            prediction_id = cursor.lastrowid
            persist_metadata(
                prediction_id=prediction_id,
                sender_domain=sender_domain,
                url_analysis=advanced["url_analysis"],
                brand_analysis=advanced["brand_analysis"],
                psych_analysis=advanced["psych_analysis"],
                attack_type=advanced["attack_type"],
                suspicious_keywords=keywords if has_keywords else [],
                final_risk=final_risk,
            )
            db.commit()

            return jsonify({
                'prediction': prediction,
                'confidence': round(confidence, 4),
                'risk_level': risk_level,
                'combined_score': round(combined_score, 4),
                'ml_probability': round(ml_prob, 4),
                'rule_score': round(rule_score, 4),
                'suspicious_keywords': keywords[:10] if has_keywords else [],
                'explanation': ' '.join(explanation_parts),
                'sender_domain': sender_domain,
                'url_analysis': advanced["url_analysis"],
                'brand_analysis': advanced["brand_analysis"],
                'psych_analysis': advanced["psych_analysis"],
                'writing_analysis': advanced["writing_analysis"],
                'attack_type': advanced["attack_type"],
                'final_risk': round(final_risk * 100, 2),
                'final_risk_level': final_risk_level,
                'highlight_keywords': build_highlight_keywords(keywords)
            })
        else:
            # Heuristic fallback when ML model cannot be loaded in current environment.
            rule_score = float(rule_based_score(combined))
            prediction = 'PHISHING' if rule_score >= 0.5 else 'LEGITIMATE'
            if rule_score >= 0.85:
                risk_level = 'Critical'
            elif rule_score >= 0.65:
                risk_level = 'High'
            elif rule_score >= 0.4:
                risk_level = 'Medium'
            else:
                risk_level = 'Safe'

            has_keywords, _keyword_count, keywords = check_suspicious_keywords(combined)
            has_url, url_count = detect_urls(combined)
            exclamation_count = count_exclamation_marks(combined)
            sender_domain = extract_sender_domain(data.get('from', ''), combined)
            advanced = run_advanced_analysis(combined, sender_domain)
            final_risk, final_risk_level = compute_final_risk(
                0.0,
                rule_score,
                advanced["url_analysis"].get("url_risk_score", 0.0),
                advanced["psych_analysis"].get("psychological_score", 0.0),
                advanced["brand_analysis"].get("impersonation_risk", 0.0),
            )

            explanation_parts = []
            if has_keywords:
                explanation_parts.append("Suspicious language detected.")
            if has_url:
                explanation_parts.append(f"Contains {url_count} URL(s).")
            if exclamation_count > 3:
                explanation_parts.append("Excessive urgency punctuation.")
            if not explanation_parts:
                explanation_parts.append("No strong phishing indicators found.")

            return jsonify({
                'prediction': prediction,
                'confidence': round(rule_score, 4),
                'risk_level': risk_level,
                'combined_score': round(rule_score, 4),
                'ml_probability': None,
                'rule_score': round(rule_score, 4),
                'suspicious_keywords': keywords[:10] if has_keywords else [],
                'explanation': ' '.join(explanation_parts),
                'sender_domain': sender_domain,
                'url_analysis': advanced["url_analysis"],
                'brand_analysis': advanced["brand_analysis"],
                'psych_analysis': advanced["psych_analysis"],
                'writing_analysis': advanced["writing_analysis"],
                'attack_type': advanced["attack_type"],
                'final_risk': round(final_risk * 100, 2),
                'final_risk_level': final_risk_level,
                'highlight_keywords': build_highlight_keywords(keywords),
                'model_available': False,
                'message': 'ML model unavailable; returned rule-based fallback analysis.'
            })
    except Exception as e:
        app.logger.exception(f"/api/predict failed: {e}")
        combined = ((email_text if 'email_text' in locals() else '') or '').lower()
        rule_score = float(rule_based_score(combined)) if combined else 0.0
        prediction = 'PHISHING' if rule_score >= 0.5 else 'LEGITIMATE'
        risk_level = 'Critical' if rule_score >= 0.85 else ('High' if rule_score >= 0.65 else ('Medium' if rule_score >= 0.4 else 'Safe'))
        has_keywords, _keyword_count, keywords = check_suspicious_keywords(combined)
        sender_domain = extract_sender_domain((data.get('from', '') if 'data' in locals() and isinstance(data, dict) else ''), combined)
        advanced = {
            "url_analysis": {"urls": [], "url_details": [], "suspicious_urls": [], "url_risk_score": 0.0, "url_risk_score_percent": 0.0, "manual_url": None, "manual_url_error": None, "auto_extracted_urls": []},
            "brand_analysis": {"mentioned_brands": [], "flagged_impersonations": [], "impersonation_risk": 0.0},
            "psych_analysis": {"psychological_score": 0.0, "psychological_level": "Low", "trigger_categories": {}},
            "writing_analysis": {"readability_score": None, "exclamation_count": 0, "capital_ratio": 0.0, "grammar_pattern_risk": 0.0},
            "attack_type": "Generic Phishing"
        }
        return jsonify({
            'prediction': prediction,
            'confidence': round(rule_score, 4),
            'risk_level': risk_level,
            'combined_score': round(rule_score, 4),
            'ml_probability': None,
            'rule_score': round(rule_score, 4),
            'suspicious_keywords': keywords[:10] if has_keywords else [],
            'explanation': 'Fallback analysis returned after processing error.',
            'sender_domain': sender_domain,
            'url_analysis': advanced["url_analysis"],
            'brand_analysis': advanced["brand_analysis"],
            'psych_analysis': advanced["psych_analysis"],
            'writing_analysis': advanced["writing_analysis"],
            'attack_type': advanced["attack_type"],
            'final_risk': round(float(advanced["url_analysis"].get("url_risk_score", 0.0)) * 100, 2),
            'final_risk_level': risk_level,
            'highlight_keywords': build_highlight_keywords(keywords),
            'model_available': bool(model and vectorizer),
            'message': f'Fallback response due to processing error: {str(e)}'
        }), 200


@app.route('/api/ocr-image', methods=['POST'])
def api_ocr_image():
    """
    OCR endpoint for frontend/plugin image uploads.
    Accepts multipart form-data with field name: image_file
    """
    try:
        image_file = request.files.get('image_file')
        if image_file is None:
            return jsonify({'status': 'error', 'error': 'No image file uploaded. Use field image_file.'}), 400

        intel = analyze_image_threat_intelligence(image_file)
        if intel.get("image_error"):
            return jsonify({'status': 'error', 'error': intel.get("image_error")}), 400

        return jsonify({
            'status': 'success',
            'extracted_text': intel.get("extracted_text") or "No text detected in image.",
            'qr_result': intel.get("qr_data"),
            'qr_phishing_detected': bool(intel.get("qr_phishing_detected")),
            'logo_impersonation_detected': bool(intel.get("logo_impersonation_detected")),
            'detected_threats': intel.get("detected_threats", []),
            'image_risk_percent': float(intel.get("image_risk_percent") or 0.0),
        })
    except Exception as exc:
        app.logger.exception(f"/api/ocr-image failed: {exc}")
        return jsonify({'status': 'error', 'error': f'Unexpected OCR error: {exc}'}), 500


@app.route('/set-language', methods=['POST'])
def set_language():
    selected_lang = request.form.get('app_language')
    if selected_lang:
        # persist selected app language in session
        session['app_language'] = selected_lang.lower()
    return redirect(url_for('home'))


@app.route('/download-plugin/<plugin_name>')
def download_plugin(plugin_name):
    """Serve plugin files from the project root as downloads (whitelisted)."""
    allowed = {
        'outlook_addon_manifest.xml','outlook_addon.js',
        'gmail_extension_manifest.json','gmail_extension_content.js','gmail_extension_background.js','gmail_extension_popup.html','gmail_extension_popup_script.js','gmail_extension_popup_styles.css',
        'apple_mail_plugin.scpt','apple_mail_plugin.js'
    }
    if plugin_name not in allowed:
        return jsonify({'error':'plugin not found'}), 404
    # send file from project directory
    return send_from_directory(os.getcwd(), plugin_name, as_attachment=True)

@app.route('/plugins')
def plugins_page():
    """Render a page to list and download available plugins."""
    allowed_plugins = {
        'Outlook Add-in': ['outlook_addon_manifest.xml', 'outlook_addon.js'],
        'Gmail Extension': [
            'gmail_extension_manifest.json', 'gmail_extension_content.js',
            'gmail_extension_background.js', 'gmail_extension_popup.html',
            'gmail_extension_popup_script.js', 'gmail_extension_popup_styles.css'
        ],
        'Apple Mail Plugin': ['apple_mail_plugin.scpt', 'apple_mail_plugin.js']
    }
    return render_template('plugins.html', plugins=allowed_plugins)

@app.route('/dashboard')
def dashboard():
    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT COUNT(*) AS total, SUM(is_phishing) AS phishing_count FROM predictions')
    stats = cursor.fetchone()

    total = stats['total'] or 0
    phishing_count = stats['phishing_count'] or 0
    legitimate_count = total - phishing_count
    detection_percentage = (phishing_count / total * 100) if total > 0 else 0

    cursor.execute('SELECT * FROM predictions ORDER BY created_at DESC LIMIT 10')
    recent_predictions = cursor.fetchall()

    trend_rows = list(reversed(recent_predictions))
    trend_labels = [f"Email {idx + 1}" for idx, _ in enumerate(trend_rows)]
    trend_data = [round(float((row['combined_score'] or 0) * 100), 1) for row in trend_rows]

    cursor.execute('SELECT * FROM analysis_metadata ORDER BY created_at DESC LIMIT 500')
    metadata_rows = cursor.fetchall()

    keyword_counter = Counter()
    brand_counter = Counter()
    trigger_counter = Counter()
    attack_counter = Counter()

    for row in metadata_rows:
        try:
            for kw in json.loads(row['suspicious_keywords'] or "[]"):
                keyword_counter[str(kw).lower()] += 1
        except Exception:
            pass
        try:
            for brand in json.loads(row['impersonated_brands'] or "[]"):
                brand_counter[str(brand).lower()] += 1
        except Exception:
            pass
        try:
            trigger_data = json.loads(row['psychological_categories'] or "{}")
            for category, hits in trigger_data.items():
                trigger_counter[category] += len(hits or [])
        except Exception:
            pass
        attack_type = row['attack_type'] or "Unknown"
        attack_counter[attack_type] += 1

    cursor.execute(
        '''
        SELECT DATE(created_at) AS day, SUM(CASE WHEN is_phishing = 1 THEN 1 ELSE 0 END) AS phishing_total
        FROM predictions
        GROUP BY DATE(created_at)
        ORDER BY day DESC
        LIMIT 14
        '''
    )
    daily_rows = list(reversed(cursor.fetchall()))
    daily_labels = [row['day'] for row in daily_rows]
    daily_phishing = [int(row['phishing_total'] or 0) for row in daily_rows]

    return render_template('dashboard.html',
                           total=total,
                           phishing_count=phishing_count,
                           legitimate_count=legitimate_count,
                           detection_percentage=detection_percentage,
                           recent_predictions=recent_predictions,
                           trend_labels=trend_labels,
                           trend_data=trend_data,
                           common_keywords=keyword_counter.most_common(10),
                           top_impersonated_brands=brand_counter.most_common(10),
                           psychological_trigger_frequency=trigger_counter.most_common(10),
                           attack_type_distribution=attack_counter.most_common(10),
                           daily_labels=daily_labels,
                           daily_phishing=daily_phishing)

@app.route('/setup')
def setup_guide():
    return render_template('setup.html')

@app.route('/predict', methods=['POST'])
def predict():
    email_text = request.form.get('email', '').strip()
    manual_url = request.form.get('manual_url', '').strip()
    sender_text = request.form.get('sender', '').strip()
    enable_translation = request.form.get('enable_translation') == 'on'
    enable_image_analysis = request.form.get('enable_image') == 'on'
    target_language = (request.form.get('target_language') or 'en').strip()
    if not target_language:
        target_language = 'en'
    if target_language not in TRANSLATION_LANGUAGES:
        target_language = 'en'

    current_lang = session.get('app_language', 'english') or 'english'
    lang = LANGUAGES.get(current_lang.lower(), LANGUAGES.get('english', {}))

    combined_text = email_text
    extracted_image_text = None
    image_error = None
    image_risk_contribution = 0.0
    image_threat_intel = None
    image_file = request.files.get('image_file')

    # Step 2: Optional Image Threat Intelligence.
    if enable_image_analysis and image_file and image_file.filename:
        image_threat_intel = analyze_image_threat_intelligence(image_file)
        extracted_image_text = image_threat_intel.get("extracted_text")
        image_error = image_threat_intel.get("image_error")
        image_risk_contribution = round(float(image_threat_intel.get("image_risk_percent") or 0.0), 2)
        if extracted_image_text and extracted_image_text != "No text detected in image.":
            combined_text = f"{combined_text}\n{extracted_image_text}".strip()

    # Step 3: Optional translation.
    detected_language = None
    translated_text = None
    translation_error = None
    analysis_text = combined_text
    if enable_translation and combined_text:
        if langdetect_detect is None or GoogleTranslator is None:
            translation_error = "Translation libraries are not available."
        else:
            try:
                detected_language = langdetect_detect(combined_text)
            except Exception:
                detected_language = None

            try:
                translated_text = GoogleTranslator(source='auto', target=target_language).translate(combined_text)
                if translated_text:
                    analysis_text = str(translated_text)
            except Exception as exc:
                translation_error = f"Translation failed: {exc}"

    # Step 4: Run detection on translated text when available.
    is_phishing = None
    ml_probability = None
    rule_score = None
    combined_score = None
    if model and vectorizer:
        try:
            transformed_text = vectorizer.transform([analysis_text])
            ml_probability = float(model.predict_proba(transformed_text)[0][1])
            rule_score = rule_based_score(analysis_text)
            combined_score = combine_predictions(ml_probability, rule_score)
            is_phishing = combined_score >= 0.5
            result = "⚠️ PHISHING EMAIL DETECTED" if is_phishing else "✅ LEGITIMATE EMAIL"
        except Exception as exc:
            app.logger.exception(f"/predict inference failed: {exc}")
            ml_probability = None
            rule_score = rule_based_score(analysis_text)
            combined_score = None
            is_phishing = None
            result = "Model inference failed. Please retrain model via train_model.py."
    else:
        result = "Model not trained yet. Please run train_model.py first."

    try:
        sender_domain = extract_sender_domain(sender_text, email_text)
        advanced = run_advanced_analysis(analysis_text, sender_domain, manual_url=manual_url)
        url_analysis = advanced["url_analysis"]
        brand_analysis = advanced["brand_analysis"]
        psych_analysis = advanced["psych_analysis"]
        writing_analysis = advanced["writing_analysis"]
        attack_type = advanced["attack_type"]

        email_risk_score = round(float((combined_score if combined_score is not None else (rule_score or 0.0)) * 100), 2)
        url_risk_score = round(float(url_analysis.get("url_risk_score_percent", 0.0)), 2)
        image_risk_score = round(float(image_risk_contribution or 0.0), 2)
        final_risk_value, final_classification = compute_final_risk(
            ml_probability or 0.0,
            rule_score or 0.0,
            url_analysis.get("url_risk_score", 0.0),
            psych_analysis.get("psychological_score", 0.0),
            brand_analysis.get("impersonation_risk", 0.0),
            image_risk_score / 100.0,
        )
        final_combined_score = round(final_risk_value * 100, 2)

        details = {
            'result': result,
            'is_phishing': is_phishing,
            'ml_probability': f"{(ml_probability or 0)*100:.2f}%" if ml_probability is not None else "N/A",
            'rule_score': f"{(rule_score or 0)*100:.2f}%" if rule_score is not None else "N/A",
            'combined_score': f"{(combined_score or 0)*100:.2f}%" if combined_score is not None else "N/A",
            'confidence': "High" if combined_score is not None and (combined_score > 0.75 or combined_score < 0.25) else "Medium",
            'translation_enabled': enable_translation,
            'detected_language': detected_language,
            'translated_text': translated_text,
            'target_language': target_language,
            'target_language_name': TRANSLATION_LANGUAGES.get(target_language, target_language),
            'translation_error': translation_error,
            'image_enabled': enable_image_analysis,
            'image_threat_intel': image_threat_intel,
            'extracted_image_text': extracted_image_text,
            'image_risk_contribution': image_risk_contribution,
            'image_error': image_error,
            'manual_url_input': manual_url or None,
            'sender_domain': sender_domain,
            'url_analysis': url_analysis,
            'brand_analysis': brand_analysis,
            'psych_analysis': psych_analysis,
            'writing_analysis': writing_analysis,
            'attack_type': attack_type,
            'email_risk_score': email_risk_score,
            'url_risk_score': url_risk_score,
            'ocr_risk_score': image_risk_score,
            'final_risk': final_combined_score,
            'final_risk_level': final_classification,
            'final_classification': final_classification
        }

        has_keywords, keyword_count, keywords = check_suspicious_keywords(analysis_text)
        url_count = len(url_analysis.get("urls", []))
        exclamation_count = count_exclamation_marks(analysis_text)
        details['warnings'] = []
        if has_keywords:
            details['warnings'].append(f"Found {keyword_count} suspicious keyword(s): {', '.join(keywords[:5])}")
        if url_count:
            details['warnings'].append(f"Contains {url_count} URL(s)")
        if manual_url and url_analysis.get("manual_url_error"):
            details['warnings'].append(url_analysis.get("manual_url_error"))
        if exclamation_count > 3:
            details['warnings'].append(f"Excessive exclamation marks ({exclamation_count} found)")
        if not details['warnings']:
            details['warnings'] = None
        details['highlight_keywords'] = build_highlight_keywords(keywords)

        # Persist prediction safely even when model is unavailable.
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute(
                '''
                INSERT INTO predictions (email_text, is_phishing, ml_probability, rule_score, combined_score)
                VALUES (?, ?, ?, ?, ?)
                ''',
                (email_text[:500], 1 if is_phishing else 0 if is_phishing is not None else None, ml_probability, rule_score, combined_score)
            )
            prediction_id = cursor.lastrowid
            persist_metadata(
                prediction_id=prediction_id,
                sender_domain=sender_domain,
                url_analysis=url_analysis,
                brand_analysis=brand_analysis,
                psych_analysis=psych_analysis,
                attack_type=attack_type,
                suspicious_keywords=keywords if 'keywords' in locals() else [],
                final_risk=float(final_combined_score) / 100.0,
            )
            db.commit()
        except Exception as exc:
            app.logger.exception(f"/predict database persistence failed: {exc}")

        return render_template(
            'index.html',
            prediction=details,
            selected_app_lang=current_lang,
            selected_target_language=target_language,
            translation_languages=TRANSLATION_LANGUAGES,
            sender_value=sender_text,
            manual_url_value=manual_url,
            lang=lang
        )
    except Exception as exc:
        app.logger.exception(f"/predict failed: {exc}")
        safe_details = {
            'result': 'Analysis failed due to a server-side error. Please try again.',
            'is_phishing': None,
            'ml_probability': 'N/A',
            'rule_score': 'N/A',
            'combined_score': 'N/A',
            'confidence': 'Unknown',
            'translation_enabled': enable_translation,
            'detected_language': detected_language,
            'translated_text': translated_text,
            'target_language': target_language,
            'target_language_name': TRANSLATION_LANGUAGES.get(target_language, target_language),
            'translation_error': translation_error,
            'image_enabled': enable_image_analysis,
            'image_threat_intel': image_threat_intel,
            'extracted_image_text': extracted_image_text,
            'image_risk_contribution': image_risk_contribution,
            'image_error': image_error or f"Server error: {exc}",
            'manual_url_input': manual_url or None,
            'sender_domain': None,
            'url_analysis': {"urls": [], "url_details": [], "suspicious_urls": [], "url_risk_score": 0.0, "url_risk_score_percent": 0.0, "manual_url": manual_url or None, "manual_url_error": None, "auto_extracted_urls": []},
            'brand_analysis': {"mentioned_brands": [], "flagged_impersonations": [], "impersonation_risk": 0.0},
            'psych_analysis': {"psychological_score": 0.0, "psychological_level": "Low", "trigger_categories": {}},
            'writing_analysis': {"readability_score": None, "exclamation_count": 0, "capital_ratio": 0.0, "grammar_pattern_risk": 0.0},
            'attack_type': 'Generic Phishing',
            'email_risk_score': 0.0,
            'url_risk_score': 0.0,
            'ocr_risk_score': round(float(image_risk_contribution or 0.0), 2),
            'final_risk': 0.0,
            'final_risk_level': 'Unknown',
            'final_classification': 'Unknown',
            'warnings': [f"Internal error: {exc}"],
            'highlight_keywords': build_highlight_keywords([]),
        }
        return render_template(
            'index.html',
            prediction=safe_details,
            selected_app_lang=current_lang,
            selected_target_language=target_language,
            translation_languages=TRANSLATION_LANGUAGES,
            sender_value=sender_text,
            manual_url_value=manual_url,
            lang=lang
        ), 200


if __name__ == '__main__':
    debug_mode = _is_truthy(os.environ.get('FLASK_DEBUG', 'false'))
    app.run(debug=debug_mode)

 






