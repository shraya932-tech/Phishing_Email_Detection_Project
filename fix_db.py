import sqlite3
import os

DATABASE = 'phishing_detection.db'

def fix_database():
    print(f"Checking database: {DATABASE}...")
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        
        # Create predictions table if it doesn't exist
        print("Creating 'predictions' table...")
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
        
        # Verify it exists
        cursor.execute("SELECT name FROM sqlite3_master WHERE type='table' AND name='predictions';")
        if cursor.fetchone():
            print("SUCCESS: 'predictions' table exists.")
        else:
            print("ERROR: Failed to create 'predictions' table.")
            
        conn.commit()
        conn.close()
        print("Database fix completed successfully.")
        
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    fix_database()
