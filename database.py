import sqlite3

def init_db():
    conn = sqlite3.connect('emails.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT,
            content TEXT,
            classification TEXT,
            risk_score REAL,
            language TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_email(subject, content, classification, risk_score, language):
    conn = sqlite3.connect('emails.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO emails (subject, content, classification, risk_score, language)
        VALUES (?, ?, ?, ?, ?)
    ''', (subject, content, classification, risk_score, language))
    conn.commit()
    conn.close()

def get_recent_emails(limit=10):
    conn = sqlite3.connect('emails.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT subject, classification, risk_score, language FROM emails
        ORDER BY id DESC
        LIMIT ?
    ''', (limit,))
    emails = cursor.fetchall()
    conn.close()
    return emails