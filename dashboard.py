from flask import Flask, render_template, jsonify, request
from utils.image_analysis import analyze_images
from utils.language_detection import detect_language
from utils.risk_calculator import hybrid_risk_score
from database import save_email, get_recent_emails

app = Flask(__name__)

# Route for the dashboard homepage
@app.route('/')
def dashboard():
    return render_template('dashboard.html')

# API endpoint for metrics
@app.route('/api/metrics')
def metrics():
    data = {
        "total_emails": 1000,
        "phishing_emails": 200,
        "accuracy": 95.5
    }
    return jsonify(data)

# API endpoint for recent email analysis
@app.route('/api/recent-emails')
def recent_emails():
    emails = get_recent_emails()
    return jsonify([{
        "subject": email[0],
        "classification": email[1],
        "risk_score": email[2],
        "language": email[3]
    } for email in emails])

# API endpoint for analyzing a new email
@app.route('/api/analyze-email', methods=['POST'])
def analyze_email():
    email_content = request.json.get('content', '')
    subject = request.json.get('subject', 'No Subject')
    language = detect_language(email_content)
    risk_score = hybrid_risk_score(email_content)
    classification = "phishing" if risk_score > 50 else "legitimate"
    save_email(subject, email_content, classification, risk_score, language)
    result = {
        "classification": classification,
        "risk_score": risk_score,
        "language": language
    }
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=False)
