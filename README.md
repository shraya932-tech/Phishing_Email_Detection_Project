# Phishing Email Detection Project

## Description
Phishing email detection platform built with Flask. It combines machine-learning classification, rule-based analysis, URL/sender intelligence, and optional image/OCR checks for phishing indicators.

## Features
- ML + rule-based phishing detection
- URL risk analysis and suspicious link scoring
- Sender-domain and impersonation checks
- Psychological trigger and writing-pattern analysis
- Optional image intelligence (OCR, QR, logo similarity)
- REST APIs for browser/email client integrations
- Dashboard with recent detection analytics

## Tech Stack
- Python 3.11+
- Flask, Flask-CORS
- scikit-learn, pandas, numpy
- easyocr, OpenCV, Pillow, imagehash, pyzbar
- langdetect, deep-translator, textstat, textblob
- SQLite

## Installation
1. Clone the repository.
2. Create and activate a virtual environment.
3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Create environment variables:

```bash
cp .env.example .env
```

5. (Optional) Train model artifacts:

```bash
python train_model.py
```

## How To Run
```bash
python app.py
```

App default URL: `http://127.0.0.1:5000`

## API Endpoints
- `POST /api/predict`
- `POST /api/analyze-email`
- `POST /api/ocr-image`

## Project Structure
- `app.py`: Flask app and API routes
- `train_model.py`: model training script
- `model/`: serialized model/vectorizer artifacts
- `templates/`, `static/`: UI templates and assets
- `utils/`: helper modules (language, translation, image analysis)
- `gmail_extension/`, `outlook_addin/`: client-side integration assets
- `Screenshots/`: UI screenshots

## Setup Notes
- `.env` must remain untracked.
- Use strong values for `APP_SECRET` and `API_KEYS`.
- For production, run behind a WSGI server and reverse proxy.
- Keep `FLASK_DEBUG=false` in production.

## Screenshots
Screenshots are available in `Screenshots/`:
- `Screenshots/Home_Page1.jpg`
- `Screenshots/Dashboard.jpg`
- `Screenshots/Plugin_Usage_Guide1.jpg`
