# Phishing Email Detection Project

## Description
A Flask-based phishing email detection system that combines machine learning and rule-based analysis, with optional image threat intelligence and multilingual support.

## Features
- ML + heuristic phishing classification
- URL, sender-domain, and psychological trigger analysis
- Optional OCR/image threat intelligence
- REST API endpoints for integration
- Web dashboard for recent analysis trends
- Gmail/Outlook/Apple Mail integration assets

## Tech Stack
- Python 3.11+
- Flask, Flask-CORS
- scikit-learn, pandas, numpy
- easyocr, OpenCV, Pillow, pyzbar
- langdetect, deep-translator
- SQLite

## Installation
1. Clone the repository.
2. Create and activate a virtual environment.
3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Create your environment file:

```bash
cp .env.example .env
```

5. Train model artifacts (if missing):

```bash
python train_model.py
```

## How To Run
```bash
python app.py
```

Open `http://127.0.0.1:5000`.

## API
- `POST /api/analyze-email`
- `POST /api/ocr-image`

## Project Structure
- `app.py`: main Flask application
- `model/`: trained model artifacts
- `templates/`, `static/`: web frontend
- `utils/`: helper modules
- `gmail_extension/`, `outlook_addin/`: client integration assets

## Notes
- Keep `.env` out of version control.
- Production deployments should run behind a WSGI server (for example, gunicorn/uwsgi) and with `FLASK_DEBUG=false`.

## Screenshots
Screenshots are not included in this repository yet.
