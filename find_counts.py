import os

file_path = 'app.py'
if os.path.exists(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
        for i, line in enumerate(lines):
            if line.strip().startswith('def predict(') or line.strip().startswith('def predict_v'):
                print(f"Line {i+1}: {line.strip()}")
            if line.strip().startswith('@app.route'):
                if '/predict' in line:
                    print(f"Line {i+1}: {line.strip()}")
else:
    print(f"File {file_path} not found.")
