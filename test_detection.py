#!/usr/bin/env python
"""
Test script to verify the phishing detection system works correctly
"""

import pickle
import os
import re
from urllib.parse import urlparse

# Load model and vectorizer
model_path = os.path.join("model", "phishing_model.pkl")
vectorizer_path = os.path.join("model", "vectorizer.pkl")

model = pickle.load(open(model_path, "rb"))
vectorizer = pickle.load(open(vectorizer_path, "rb"))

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
    """Calculate rule-based phishing score (0.0 to 1.0)"""
    score = 0.0
    
    has_keywords, keyword_count, keywords = check_suspicious_keywords(text)
    if has_keywords:
        score += min(0.3, keyword_count * 0.1)
    
    has_url, url_count = detect_urls(text)
    if has_url:
        score += min(0.2, url_count * 0.1)
    
    exclamation_count = count_exclamation_marks(text)
    if exclamation_count > 3:
        score += min(0.1, (exclamation_count - 3) * 0.02)
    
    urgency_keywords = ['urgent', 'immediately', 'action required', 'asap', 'now']
    urgency_count = sum(1 for keyword in urgency_keywords if keyword in text.lower())
    if urgency_count > 0:
        score += min(0.2, urgency_count * 0.1)
    
    return score

def combine_predictions(ml_prob, rule_score):
    """Combine ML model probability and rule-based score"""
    combined_score = (ml_prob * 0.7) + (rule_score * 0.3)
    return combined_score

# Test cases
test_emails = [
    {
        "name": "Obvious Phishing",
        "text": "URGENT! Your PayPal account has been suspended. Click here to verify your identity immediately!"
    },
    {
        "name": "Legitimate Email",
        "text": "Hi Sarah, the meeting is scheduled for tomorrow at 2 PM in conference room B. See you there!"
    },
    {
        "name": "Banking Phishing",
        "text": "Unusual activity detected on your bank account. Verify your credentials now at this link: http://secure-update.com"
    },
    {
        "name": "Legitimate Newsletter",
        "text": "Thank you for subscribing to our newsletter. Here are this month's top stories and industry updates."
    }
]

print("=" * 70)
print("PHISHING EMAIL DETECTION SYSTEM - TEST RESULTS")
print("=" * 70)
print()

for i, test_case in enumerate(test_emails, 1):
    print(f"Test {i}: {test_case['name']}")
    print("-" * 70)
    print(f"Email: {test_case['text'][:80]}...")
    print()
    
    email_text = test_case['text']
    
    # ML Prediction
    transformed_text = vectorizer.transform([email_text])
    ml_prediction = model.predict(transformed_text)[0]
    ml_probability = model.predict_proba(transformed_text)[0][1]
    
    # Rule-based Score
    rule_score = rule_based_score(email_text)
    
    # Combined Score
    combined_score = combine_predictions(ml_probability, rule_score)
    final_prediction = 1 if combined_score >= 0.5 else 0
    
    # Detailed Analysis
    has_keywords, keyword_count, keywords = check_suspicious_keywords(email_text)
    has_url, url_count = detect_urls(email_text)
    exclamation_count = count_exclamation_marks(email_text)
    
    print(f"ML Model Confidence:     {ml_probability*100:.2f}%")
    print(f"Rule-Based Score:        {rule_score*100:.2f}%")
    print(f"Combined Score:          {combined_score*100:.2f}%")
    print()
    print(f"Suspicious Keywords:     {keyword_count} found" + (f" ({', '.join(keywords[:3])})" if keywords else ""))
    print(f"URLs Detected:           {url_count}")
    print(f"Exclamation Marks:       {exclamation_count}")
    print()
    
    result = "[PHISHING DETECTED]" if final_prediction == 1 else "[LEGITIMATE]"
    print(f"FINAL PREDICTION: {result}")
    print()
    print()

print("=" * 70)
print("[OK] Test completed successfully!")
print("=" * 70)
