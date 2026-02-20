import re
import os
import hashlib
from PIL import Image
from io import BytesIO
import pytesseract
import requests

# Simple brand keywords
BRAND_KEYWORDS = ['paypal', 'apple', 'microsoft', 'amazon', 'google', 'bank', 'chase', 'wells fargo']
URGENCY_KEYWORDS = ['urgent', 'verify', 'immediately', 'action required', 'suspended', 'verify now']


def ocr_image(pil_image):
    """Run OCR on a PIL Image and return extracted text."""
    try:
        text = pytesseract.image_to_string(pil_image)
        return text
    except Exception:
        return ''


def get_image_pil(file_storage):
    """Return PIL Image object from Flask FileStorage or URL string."""
    try:
        if hasattr(file_storage, 'read'):
            img = Image.open(file_storage).convert('RGB')
            return img
        elif isinstance(file_storage, str) and file_storage.startswith('http'):
            resp = requests.get(file_storage, timeout=5)
            if resp.status_code == 200:
                return Image.open(BytesIO(resp.content)).convert('RGB')
    except Exception:
        return None


def detect_suspicious_from_text(text):
    text_lower = (text or '').lower()
    found_brands = [b for b in BRAND_KEYWORDS if b in text_lower]
    found_urgency = [k for k in URGENCY_KEYWORDS if k in text_lower]
    urls = re.findall(r'http[s]?://\S+', text_lower)
    return {
        'brands': found_brands,
        'urgency_keywords': found_urgency,
        'urls': urls
    }


def analyze_images(file_list):
    """Accepts a list of Flask FileStorage objects. Returns combined analysis."""
    results = []
    total_suspicious = 0
    combined_text = ''

    for f in file_list:
        img = get_image_pil(f)
        if img is None:
            continue
        # OCR
        text = ocr_image(img)
        combined_text += '\n' + text
        suspicious = detect_suspicious_from_text(text)
        risk = 0.0
        if suspicious['brands']:
            risk += 0.5
        if suspicious['urgency_keywords']:
            risk += 0.2
        if suspicious['urls']:
            risk += 0.3
        risk = min(1.0, risk)
        if risk > 0:
            total_suspicious += 1
        # thumbnail
        try:
            buf = BytesIO()
            img.thumbnail((400,400))
            img.save(buf, format='JPEG')
            thumb = 'data:image/jpeg;base64,' + (buf.getvalue()).hex()
        except Exception:
            thumb = None

        results.append({
            'filename': getattr(f, 'filename', 'uploaded'),
            'extracted_text': text.strip(),
            'suspicious': suspicious,
            'image_risk': risk,
            'thumbnail': thumb
        })

    overall_image_risk = 0.0
    if results:
        overall_image_risk = sum(r['image_risk'] for r in results) / len(results)

    return {
        'images': results,
        'total_images': len(results),
        'suspicious_images': total_suspicious,
        'combined_image_text': combined_text.strip(),
        'overall_image_risk': round(overall_image_risk, 3)
    }
