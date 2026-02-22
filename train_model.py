import pandas as pd
import pickle
import os
import re
import logging
import nltk
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# Download NLTK resources
try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords')

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger(__name__)

# Enhanced Phishing Email Dataset (realistic examples)
data = {
    "email": [
        # Phishing emails (label=1)
        "Your account has been suspended. Click here to verify immediately.",
        "URGENT! Verify your PayPal account now or it will be closed.",
        "Congratulations! You've won a prize. Click here to claim.",
        "Suspicious activity detected. Update your password immediately.",
        "Confirm your Amazon account details by clicking this link.",
        "Your bank account requires immediate verification.",
        "Action Required: Unusual sign-in activity detected on your account.",
        "Verify your credit card information to continue shopping.",
        "Click here to unlock your account.",
        "Urgent message: Your email account will expire soon.",
        "Re-activate your account by clicking this urgent link.",
        "Secure your account now or face suspension.",
        "Confirm your identity by providing your credentials.",
        "Your Microsoft account needs verification.",
        "Click to verify your identity immediately.",
        "Your Netflix account has been locked.",
        "Urgent action required on your account.",
        "Verify your Gmail account now.",
        "Your Apple ID has been restricted.",
        "Update your billing information urgently.",
        "Confirm your Facebook account access.",
        "Your eBay account is at risk.",
        "Validate your Instagram account.",
        "Your Dropbox storage is full.",
        "Urgent security alert on your account.",
        # Legitimate emails (label=0)
        "Hi, the team meeting is scheduled for tomorrow at 2 PM in conference room B.",
        "Thank you for your purchase. Your order has been confirmed.",
        "Here are your quarterly earnings report.",
        "Good morning, just checking in on the project status.",
        "Welcome to our company! We're excited to have you on board.",
        "Your flight confirmation: Flight 123 departing at 10 AM.",
        "Happy birthday! Enjoy 20% off your next purchase.",
        "Your gym membership renewal is coming up next month.",
        "Project update: The deadline has been extended to next Friday.",
        "Hi Sarah, lunch tomorrow at noon?",
        "Your prescription is ready for pickup at the pharmacy.",
        "Thank you for attending our webinar.",
        "Confirmation: Your appointment on January 15 at 3 PM.",
        "Newsletter: Latest industry news and trends.",
        "Your insurance policy details are attached.",
        "Reminder: Team lunch celebration on Friday at 5 PM.",
        "Your streaming service subscription receipt.",
        "Thanks for your business this month.",
        "Your online course enrollment is confirmed.",
        "Company picnic next Saturday - please RSVP.",
        "Your car insurance renewal notice.",
        "Feedback request: How was your experience?",
        "Your package has been delivered.",
        "Thanks for contacting our support team.",
        "Your hotel reservation confirmation for your stay.",
    ],
    "label": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

df = pd.DataFrame(data)

logger.info(f"Total emails in dataset: {len(df)}")
logger.info(f"Phishing emails: {(df['label'] == 1).sum()}")
logger.info(f"Legitimate emails: {(df['label'] == 0).sum()}")
logger.info("")

# Text preprocessing function
def preprocess_text(text):
    """
    Comprehensive text preprocessing:
    - Lowercase conversion
    - Remove punctuation
    - Remove stopwords
    - Apply stemming
    """
    # Convert to lowercase
    text = text.lower()
    
    # Remove URLs
    text = re.sub(r'http\S+|www\S+|https\S+', '', text, flags=re.MULTILINE)
    
    # Remove email addresses
    text = re.sub(r'\S+@\S+', '', text)
    
    # Remove special characters and digits, keep only letters and spaces
    text = re.sub(r'[^a-zA-Z\s]', '', text)
    
    # Remove extra whitespaces
    text = ' '.join(text.split())
    
    # Remove stopwords and apply stemming
    stop_words = set(stopwords.words('english'))
    stemmer = PorterStemmer()
    words = text.split()
    words = [stemmer.stem(word) for word in words if word not in stop_words]
    
    return ' '.join(words)

# Apply preprocessing to all emails
logger.info("Preprocessing emails...")
df['email_processed'] = df['email'].apply(preprocess_text)

# TF-IDF Vectorization with bigrams
logger.info("Vectorizing with TF-IDF (1,2)-grams...")
vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=500, min_df=1, max_df=0.8)
X = vectorizer.fit_transform(df['email_processed'])
y = df['label']

# Train-test split with stratification
logger.info("Splitting dataset with stratification...")
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

logger.info(f"Training set size: {X_train.shape[0]}")
logger.info(f"Test set size: {X_test.shape[0]}")
logger.info("")

# Train Logistic Regression model
logger.info("Training Logistic Regression model...")
model = LogisticRegression(max_iter=200, random_state=42)
model.fit(X_train, y_train)

# Evaluate model
y_pred_train = model.predict(X_train)
y_pred_test = model.predict(X_test)

train_accuracy = accuracy_score(y_train, y_pred_train)
test_accuracy = accuracy_score(y_test, y_pred_test)
precision = precision_score(y_test, y_pred_test)
recall = recall_score(y_test, y_pred_test)
f1 = f1_score(y_test, y_pred_test)

logger.info("=" * 50)
logger.info("MODEL PERFORMANCE METRICS")
logger.info("=" * 50)
logger.info(f"Training Accuracy: {train_accuracy:.4f} ({train_accuracy*100:.2f}%)")
logger.info(f"Test Accuracy: {test_accuracy:.4f} ({test_accuracy*100:.2f}%)")
logger.info(f"Precision: {precision:.4f}")
logger.info(f"Recall: {recall:.4f}")
logger.info(f"F1-Score: {f1:.4f}")
logger.info("=" * 50)
logger.info("")

# Create model directory if it doesn't exist
os.makedirs("model", exist_ok=True)

# Save model and vectorizer
pickle.dump(model, open("model/phishing_model.pkl", "wb"))
pickle.dump(vectorizer, open("model/vectorizer.pkl", "wb"))

logger.info("Model trained and saved successfully.")
logger.info("Files saved:")
logger.info("  - model/phishing_model.pkl")
logger.info("  - model/vectorizer.pkl")
