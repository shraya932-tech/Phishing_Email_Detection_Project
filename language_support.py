"""
Multi-Language Support Module for Phishing Detection
Supports: English, Spanish, French, German, Portuguese, Italian, Chinese, Japanese
"""

from textblob import TextBlob
from googletrans import Translator
import pickle
import os

class LanguageSupport:
    """Handle multi-language email detection"""
    
    def __init__(self):
        self.translator = Translator()
        self.supported_languages = {
            'en': 'English',
            'es': 'Spanish',
            'fr': 'French',
            'de': 'German',
            'pt': 'Portuguese',
            'it': 'Italian',
            'zh-cn': 'Chinese (Simplified)',
            'zh-tw': 'Chinese (Traditional)',
            'ja': 'Japanese',
            'ko': 'Korean',
            'ru': 'Russian',
        }
        
        # Phishing keywords in multiple languages
        self.keywords_by_language = {
            'en': ['urgent', 'verify', 'account suspended', 'click here', 'confirm identity',
                   'update password', 'validate', 'reactivate', 'unlock account'],
            'es': ['urgente', 'verificar', 'cuenta suspendida', 'haz clic aquí', 'confirmar identidad',
                   'actualizar contraseña', 'validar', 'reactivar', 'desbloquear cuenta'],
            'fr': ['urgent', 'vérifier', 'compte suspendu', 'cliquez ici', 'confirmer identité',
                   'mettre à jour mot de passe', 'valider', 'réactiver', 'déverrouiller compte'],
            'de': ['dringend', 'überprüfen', 'konto gesperrt', 'hier klicken', 'identität bestätigen',
                   'passwort aktualisieren', 'validieren', 'reaktivieren', 'konto entsperren'],
            'pt': ['urgente', 'verificar', 'conta suspensa', 'clique aqui', 'confirmar identidade',
                   'atualizar senha', 'validar', 'reativar', 'desbloquear conta'],
            'it': ['urgente', 'verificare', 'account sospeso', 'clicca qui', 'conferma identità',
                   'aggiorna password', 'convalidare', 'riattivare', 'sblocca account'],
            'zh-cn': ['紧急', '验证', '账户已暂停', '点击此处', '确认身份',
                      '更新密码', '验证', '重新激活', '解锁账户'],
            'ja': ['緊急', '確認', 'アカウントが停止されました', 'ここをクリック', '身元確認',
                   'パスワード更新', '検証', '再度有効化', 'アカウント解除'],
        }
    
    def detect_language(self, text):
        """Detect language of email text"""
        try:
            blob = TextBlob(text)
            detected_lang = blob.detect_language()
            language_name = self.supported_languages.get(detected_lang, 'Unknown')
            return detected_lang, language_name
        except Exception as e:
            return 'en', 'English'  # Default to English
    
    def translate_to_english(self, text, source_language='auto'):
        """Translate email text to English"""
        try:
            if source_language == 'en' or source_language == 'auto':
                # Detect if not specified
                detected_lang, _ = self.detect_language(text)
                if detected_lang == 'en':
                    return text, 'English'
                source_language = detected_lang
            
            translation = self.translator.translate(text, src_lang=source_language, dest_lang='en')
            language_name = self.supported_languages.get(source_language, 'Unknown')
            return translation['text'], language_name
        except Exception as e:
            print(f"Translation error: {str(e)}")
            return text, 'Unknown'
    
    def check_keywords_multilingual(self, text, language='en'):
        """Check for phishing keywords in specified language"""
        text_lower = text.lower()
        keywords = self.keywords_by_language.get(language, self.keywords_by_language['en'])
        
        found_keywords = []
        for keyword in keywords:
            if keyword in text_lower:
                found_keywords.append(keyword)
        
        return len(found_keywords) > 0, len(found_keywords), found_keywords
    
    def process_multilingual_email(self, text, vectorizer, model):
        """
        Process email in any language:
        1. Detect language
        2. Translate to English
        3. Check keywords in original language
        4. Apply ML model to English translation
        """
        # Detect language
        lang_code, lang_name = self.detect_language(text)
        
        # Translate to English if not already
        if lang_code != 'en':
            english_text, _ = self.translate_to_english(text, lang_code)
        else:
            english_text = text
        
        # Check keywords in original language
        has_keywords, keyword_count, keywords = self.check_keywords_multilingual(text, lang_code)
        
        # Apply ML model to English version
        try:
            transformed_text = vectorizer.transform([english_text])
            prediction = model.predict(transformed_text)[0]
            probability = model.predict_proba(transformed_text)[0][1]
        except Exception as e:
            prediction = 0
            probability = 0.0
        
        return {
            'detected_language': lang_name,
            'language_code': lang_code,
            'translated_text': english_text,
            'keywords_found': has_keywords,
            'keyword_count': keyword_count,
            'keywords': keywords,
            'ml_prediction': prediction,
            'ml_probability': probability
        }
    
    def get_supported_languages(self):
        """Return list of supported languages"""
        return self.supported_languages
    
    def translate_result(self, result_text, target_language='en'):
        """Translate result message to target language"""
        try:
            if target_language == 'en':
                return result_text
            
            translation = self.translator.translate(result_text, dest_lang=target_language)
            return translation['text']
        except Exception as e:
            return result_text


# Example usage
if __name__ == '__main__':
    lang_support = LanguageSupport()
    
    # Test with Spanish email
    spanish_email = "¡URGENTE! Verifica tu cuenta ahora o será suspendida. Haz clic aquí"
    result = lang_support.process_multilingual_email(spanish_email, None, None)
    
    print(f"Detected Language: {result['detected_language']}")
    print(f"Translated: {result['translated_text']}")
    print(f"Keywords Found: {result['keyword_count']}")
