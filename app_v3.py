from flask import Flask, render_template, request, jsonify, send_from_directory, session, redirect, url_for, abort
from flask_cors import CORS
import pickle
import json
import os
import re
from urllib.parse import urlparse
import sys
import subprocess
from flask import abort
import sqlite3
from flask import g

# Continue with the Flask app setup
app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'dev-secret')
# Enable CORS for plugin API routes
CORS(app, resources={r"/api/*": {"origins": "*"}})

DATABASE = 'phishing_detection.db'

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            DATABASE,
            detect_types=sqlite3.PARSE_DECLTYPES
        )
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)

    if db is not None:
        db.close()

def init_db():
    """Initialize the database with the predictions table."""
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS predictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_text TEXT NOT NULL,
                is_phishing BOOLEAN NOT NULL,
                ml_probability REAL,
                rule_score REAL,
                combined_score REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        db.commit()

# Initialize DB on import if running directly
if __name__ != '__main__':
     pass # g is not available outside request context or app context easily at import time for some setups, but we call it in main

# Import advanced modules
try:
    from language_support import LanguageSupport
    language_support_available = True
except ImportError:
    language_support_available = False

try:
    from image_detection import ImagePhishingDetector
    image_detection_available = True
except ImportError:
    image_detection_available = False

# new utils
try:
    from utils.image_analysis import analyze_images
    from utils.language_detection import detect_language, is_supported
    from utils.translation import translate_text
    from utils.risk_calculator import hybrid_risk_score, risk_label
    utils_available = True
except Exception:
    utils_available = False

# Define a list of valid API keys
VALID_API_KEYS = ["your-secure-api-key"]

model_path = os.path.join("model", "phishing_model.pkl")
vectorizer_path = os.path.join("model", "vectorizer.pkl")

# If model files are missing, try to train automatically (best-effort)
if not (os.path.exists(model_path) and os.path.exists(vectorizer_path)):
    try:
        print('[INFO] Model files missing — running training script...')
        subprocess.check_call([sys.executable, 'train_model.py'])
    except Exception as e:
        print(f"[WARN] Auto-train failed: {e}")

if os.path.exists(model_path) and os.path.exists(vectorizer_path):
    model = pickle.load(open(model_path, "rb"))
    vectorizer = pickle.load(open(vectorizer_path, "rb"))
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

def detect_urls(text):
    """Check if email contains URLs"""
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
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
    # Default translate selection
    selected_translate = 'en'
    return render_template('index.html', current_lang=current_lang, selected_translate=selected_translate, lang=lang)

@app.route('/predict', methods=['POST'])
def predict():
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

    else:
        result = "Model not trained yet. Please run train_model.py first."
        details = {'result': result, 'is_phishing': None}

    # Final hybrid risk
    try:
        brand_flag = len(re.findall('|'.join(['paypal','apple','microsoft','bank','amazon']), (combined_text or '').lower()))>0
        url_count = len(re.findall(r'http[s]?://\S+', (combined_text or '').lower()))
        image_risk_val = float(details.get('image_risk_score') or 0.0)
        final = hybrid_risk_score(ml_probability if 'ml_probability' in locals() else 0.0, rule_score if 'rule_score' in locals() else 0.0, image_risk_val, brand_flag, url_count)
        details['final_score'] = final
        details['final_label'] = risk_label(final)
    except Exception:
        pass

    # Insert prediction into database
    db = get_db()
    cursor = db.cursor()
    cursor.execute('''
        INSERT INTO predictions (email_text, is_phishing, ml_probability, rule_score, combined_score)
        VALUES (?, ?, ?, ?, ?)
    ''', (email_text, is_phishing, ml_probability, rule_score, combined_score))
    db.commit()

    # Return the prediction result
    return render_template('index.html', prediction=details, selected_translate=selected_translate, selected_app_lang=current_lang, lang=lang)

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
            prediction = model.predict(X)[0]
            ml_probability = model.predict_proba(X)[0][1]
            
            # Rule-based prediction
            rule_score = rule_based_score(email_text)
            
            # Combined score
            combined_score = combine_predictions(ml_probability, rule_score)
            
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
            
            # Build response
            response = {
                'status': 'success',
                'is_phishing': bool(is_phishing),
                'ml_probability': float(ml_probability),
                'rule_score': float(rule_score),
                'combined_score': float(combined_score),
                'warnings': warnings if warnings else [],
                'message': 'PHISHING DETECTED' if is_phishing else 'LEGITIMATE',
                'confidence': 'High' if combined_score > 0.75 or combined_score < 0.25 else 'Medium'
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
            # compute hybrid final score for API
            try:
                brand_flag = len(re.findall('|'.join(['paypal','apple','microsoft','bank','amazon']), email_text.lower()))>0
                url_count = len(re.findall(r'http[s]?://\S+', email_text.lower()))
                image_risk_val = float(response.get('image_risk_score') or 0.0)
                final = hybrid_risk_score(float(response.get('ml_probability') or 0.0), float(response.get('rule_score') or 0.0), image_risk_val, brand_flag, url_count)
                response['final_score'] = final
                response['final_label'] = risk_label(final)
            except Exception:
                pass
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

            # Map numeric confidence to risk levels
            if confidence >= 0.85:
                risk_level = 'Critical'
            elif confidence >= 0.65:
                risk_level = 'High'
            elif confidence >= 0.4:
                risk_level = 'Medium'
            else:
                risk_level = 'Low'

            return jsonify({
                'prediction': prediction,
                'confidence': round(confidence, 4),
                'risk_level': risk_level,
                'combined_score': round(combined_score, 4),
                'ml_probability': round(ml_prob, 4),
                'rule_score': round(rule_score, 4)
            })
        else:
            return jsonify({'error': 'Model not available. Please train model.'}), 500
    except Exception as e:
        return jsonify({'error': f'Unexpected error: {str(e)}'}), 500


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
    init_db()  # Ensure table exists before querying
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

    # Prepare data for charts
    trend_labels = []
    trend_data = []
    # Reverse to show chronology (older -> newer)
    for i, row in enumerate(reversed(recent_predictions)):
        trend_labels.append(f"Email {i+1}")
        # row is a sqlite3.Row, allow access by key
        score = row['combined_score'] if 'combined_score' in row.keys() else 0.0
        trend_data.append(round(score * 100, 2))

    return render_template('dashboard.html',
                           total=total,
                           phishing_count=phishing_count,
                           legitimate_count=legitimate_count,
                           detection_percentage=detection_percentage,
                           recent_predictions=recent_predictions,
                           trend_labels=trend_labels,
                           trend_data=trend_data)

@app.route('/plugin')
def plugin():
    """Renders the plugin simulation page (reusing plugins.html but allowing simulation)."""
    # Simply reuse the same template; the template will have the simulation logic
    return plugins_page()

if __name__ == '__main__':
    init_db()  # Initialize DB on startup
    app.run(debug=True)
