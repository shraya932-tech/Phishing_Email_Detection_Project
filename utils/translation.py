from deep_translator import GoogleTranslator

LANG_MAP = {
    'english': 'en',
    'hindi': 'hi',
    'kannada': 'kn',
    'telugu': 'te'
}


def translate_text(text, target='en'):
    try:
        translated = GoogleTranslator(source='auto', target=target).translate(text)
        return translated
    except Exception:
        return None
