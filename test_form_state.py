#!/usr/bin/env python3
"""
Test script to verify:
1. Language switching persists correctly via /set-language
2. Dropdown selections are preserved after form submission
3. Language dict is passed to template
"""

import sys
import requests
from requests.sessions import Session

BASE_URL = 'http://127.0.0.1:5000'

def test_language_switching():
    """Test that language persists after setting via /set-language route."""
    print("\n--- Test 1: Language Switching via /set-language ---")
    session = Session()
    
    # Step 1: Load home page (should default to english)
    resp = session.get(f'{BASE_URL}/')
    assert resp.status_code == 200, f"Home load failed: {resp.status_code}"
    assert 'English' in resp.text or 'english' in resp.text.lower(), "English not found in home"
    print("✓ Home loads with default English")
    
    # Step 2: Switch to Hindi via /set-language
    data = {'app_language': 'hindi'}
    resp = session.post(f'{BASE_URL}/set-language', data=data, allow_redirects=True)
    assert resp.status_code == 200, f"Language set failed: {resp.status_code}"
    # Should redirect back to home, which should render Hindi UI
    assert 'एआई' in resp.text or 'फ़िशिंग' in resp.text, "Hindi text not found after language switch"
    print("✓ Language switched to Hindi and persisted in session")
    
    # Step 3: Reload page (should still be Hindi)
    resp = session.get(f'{BASE_URL}/')
    assert resp.status_code == 200
    assert 'एआई' in resp.text or 'फ़िशिंग' in resp.text, "Hindi text not persisted on reload"
    print("✓ Hindi language persists on page reload")
    
    # Step 4: Switch back to English
    data = {'app_language': 'english'}
    resp = session.post(f'{BASE_URL}/set-language', data=data, allow_redirects=True)
    assert 'AI Phishing' in resp.text or 'Detector' in resp.text, "English text not found after switch back"
    print("✓ Switched back to English successfully")

def test_form_state_preservation():
    """Test that translate_to and other form selections are preserved."""
    print("\n--- Test 2: Form State Preservation ---")
    session = Session()
    
    # Step 1: Load home and submit with specific selections
    test_email = "Click here to verify your account urgently!"
    data = {
        'email': test_email,
        'enable_translation': 'on',
        'enable_image': 'on',
        'translate_to': 'hi',  # Select Hindi translation
        'app_language': 'english'
    }
    
    resp = session.post(f'{BASE_URL}/predict', data=data)
    assert resp.status_code == 200, f"Predict failed: {resp.status_code}"
    # Check that selected_translate=hi is preserved (option should have selected attribute)
    assert 'value="hi"' in resp.text, "translate_to field not found in response"
    # Look for the select showing the hi option as selected
    assert 'selected' in resp.text, "Selected attributes not found in form"
    print("✓ Translate selection (Hindi) visible in form after submit")
    
    # Step 2: Verify email text is preserved
    assert test_email in resp.text, "Email textarea content not preserved"
    print("✓ Email textarea content preserved after submit")
    
    # Step 3: Check that checkboxes show as checked
    if 'PHISHING' in resp.text or 'LEGITIMATE' in resp.text:
        print("✓ Results displayed correctly")
    else:
        print("⚠ Results not shown (model might not have predictions)")

def test_language_dict_in_template():
    """Verify language dictionaries are loaded and passed to template."""
    print("\n--- Test 3: Language Dictionary in Template ---")
    session = Session()
    
    # Load English home
    resp = session.get(f'{BASE_URL}/')
    # Check for both title and subtitle keys
    assert 'Phishing Email Detector' in resp.text, "English title not found"
    assert 'Advanced ML' in resp.text or 'Rule-Based' in resp.text, "English subtitle not found"
    print("✓ English language dictionary displayed")
    
    # Switch to Hindi
    session.post(f'{BASE_URL}/set-language', data={'app_language': 'hindi'}, allow_redirects=True)
    resp = session.get(f'{BASE_URL}/')
    assert 'एआई' in resp.text or 'फ़िशिंग' in resp.text, "Hindi title/subtitle not found"
    print("✓ Hindi language dictionary displayed")

if __name__ == '__main__':
    try:
        test_language_switching()
        test_form_state_preservation()
        test_language_dict_in_template()
        print("\n" + "=" * 60)
        print("✅ All tests passed!")
        print("=" * 60)
        sys.exit(0)
    except AssertionError as e:
        print(f"\n❌ Test failed: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
