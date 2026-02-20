from langdetect import detect, DetectorFactory

DetectorFactory.seed = 0

SUPPORTED = ['en','hi','kn','te']


def detect_language(text):
    try:
        lang = detect(text)
        return lang
    except Exception:
        return None


def is_supported(lang_code):
    return lang_code in SUPPORTED
