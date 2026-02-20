"""
Image-Based Phishing Detection Module
Detects fake logos, brand spoofing, and suspicious images
"""

import os
import re
import hashlib
from urllib.parse import urlparse
import ipaddress
import socket
import requests
from PIL import Image
from io import BytesIO

ALLOW_REMOTE_IMAGE_FETCH = str(os.environ.get("ALLOW_REMOTE_IMAGE_FETCH", "false")).strip().lower() in {"1", "true", "yes", "on"}


def _is_public_http_url(url):
    try:
        parsed = urlparse((url or "").strip())
        if parsed.scheme not in {"http", "https"}:
            return False
        host = (parsed.hostname or "").strip()
        if not host or host.lower() == "localhost":
            return False

        addresses = []
        try:
            addresses.append(ipaddress.ip_address(host))
        except ValueError:
            infos = socket.getaddrinfo(host, None)
            addresses.extend(ipaddress.ip_address(item[4][0]) for item in infos if item and item[4])

        if not addresses:
            return False
        for addr in addresses:
            if (
                addr.is_private
                or addr.is_loopback
                or addr.is_link_local
                or addr.is_multicast
                or addr.is_reserved
                or addr.is_unspecified
            ):
                return False
        return True
    except Exception:
        return False

class ImagePhishingDetector:
    """Detect phishing through image analysis"""
    
    def __init__(self):
        # Known brand logo hashes (simplified)
        self.trusted_logos = {
            'microsoft': ['logo_microsoft_hash_1', 'logo_microsoft_hash_2'],
            'apple': ['logo_apple_hash_1'],
            'google': ['logo_google_hash_1'],
            'amazon': ['logo_amazon_hash_1'],
            'facebook': ['logo_facebook_hash_1'],
            'paypal': ['logo_paypal_hash_1'],
            'bank_of_america': ['logo_bofa_hash_1'],
            'chase': ['logo_chase_hash_1'],
        }
        
        # Suspicious image characteristics (threshold, description)
        self.suspicious_indicators = {
            'low_resolution': (100, 'Very low resolution - suspicious'),
            'extreme_aspect_ratio': (5, 'Unusual aspect ratio'),
            'file_size_too_large': (5000000, 'Suspiciously large file'),
            'suspicious_extension': ['.exe', '.scr', '.bat', '.cmd'],
        }
        
        # Brands commonly impersonated
        self.impersonated_brands = [
            'paypal', 'apple', 'microsoft', 'amazon', 'google',
            'facebook', 'instagram', 'twitter', 'linkedin',
            'bank', 'wells fargo', 'chase', 'irs', 'tax'
        ]
    
    def extract_image_hash(self, image_or_path):
        """Calculate hash of image for comparison.
        Accepts a PIL Image object or a filesystem path/URL string.
        """
        try:
            if isinstance(image_or_path, Image.Image):
                img = image_or_path
            else:
                # treat as path or file-like
                img = Image.open(image_or_path)

            # Resize to standard size for consistent hashing
            img_resized = img.resize((200, 200)).convert('RGB')
            img_bytes = img_resized.tobytes()
            return hashlib.md5(img_bytes).hexdigest()
        except Exception:
            return None
    
    def extract_images_from_email(self, email_content):
        """Extract embedded images from email"""
        images = []
        
        # Parse email for image tags
        img_pattern = r'<img[^>]+src=["\']([^"\']+)["\']'
        img_urls = re.findall(img_pattern, email_content, re.IGNORECASE)
        
        for url in img_urls:
            if url.startswith('http'):
                images.append({'type': 'url', 'source': url})
            elif url.startswith('cid:'):  # Embedded image reference
                images.append({'type': 'embedded', 'source': url})
            elif url.startswith('data:'):  # Data URI
                images.append({'type': 'data_uri', 'source': url})
        
        return images
    
    def download_image(self, url, timeout=5):
        """Safely download image from URL"""
        try:
            if not ALLOW_REMOTE_IMAGE_FETCH or not _is_public_http_url(url):
                return None
            response = requests.get(url, timeout=timeout, verify=True, allow_redirects=False)
            content_type = (response.headers.get("Content-Type") or "").lower()
            if response.status_code == 200 and content_type.startswith("image/"):
                return Image.open(BytesIO(response.content))
        except Exception:
            return None
    
    def analyze_image(self, image):
        """Analyze image for suspicious characteristics"""
        analysis = {
            'width': image.width,
            'height': image.height,
            'format': image.format,
            'mode': image.mode,
            'file_size': len(image.tobytes()),
            'aspect_ratio': image.width / image.height if image.height > 0 else 0,
        }
        
        # Check for suspicious characteristics
        suspicious_flags = []
        
        if image.width < 50 or image.height < 50:
            suspicious_flags.append('Very small image (could be hidden)')
        
        if analysis['aspect_ratio'] > 5 or analysis['aspect_ratio'] < 0.2:
            suspicious_flags.append('Unusual aspect ratio')
        
        if image.mode not in ['RGB', 'RGBA']:
            suspicious_flags.append(f'Unusual color mode: {image.mode}')
        
        analysis['suspicious_flags'] = suspicious_flags
        analysis['is_suspicious'] = len(suspicious_flags) > 0
        
        return analysis
    
    def compare_with_trusted_logo(self, image_hash, brand_name):
        """Compare image hash with known trusted logos"""
        brand_key = brand_name.lower().replace(' ', '_')
        
        if brand_key in self.trusted_logos:
            trusted_hashes = self.trusted_logos[brand_key]
            if image_hash in trusted_hashes:
                return True, 'Matches trusted logo'
            else:
                return False, 'Does NOT match trusted logo (possible fake)'
        
        return None, 'Brand not in trusted database'
    
    def detect_brand_impersonation(self, email_content):
        """Check if email impersonates known brands"""
        content_lower = email_content.lower()
        detected_brands = []
        
        for brand in self.impersonated_brands:
            if brand in content_lower:
                detected_brands.append(brand)
        
        return len(detected_brands) > 0, detected_brands
    
    def analyze_email_images(self, email_content):
        """Complete image analysis of email"""
        results = {
            'total_images': 0,
            'images_analysis': [],
            'suspicious_images': 0,
            'impersonated_brands': [],
            'overall_risk': 'Low',
        }
        
        # Extract images
        images = self.extract_images_from_email(email_content)
        results['total_images'] = len(images)
        
        # Analyze each image
        for img_data in images:
            if img_data['type'] == 'url':
                img = self.download_image(img_data['source'])
                if img:
                    analysis = self.analyze_image(img)
                    img_hash = self.extract_image_hash(img_data['source'])
                    analysis['url'] = img_data['source']
                    results['images_analysis'].append(analysis)
                    
                    if analysis['is_suspicious']:
                        results['suspicious_images'] += 1
        
        # Check for brand impersonation
        has_brands, brands = self.detect_brand_impersonation(email_content)
        if has_brands:
            results['impersonated_brands'] = brands
        
        # Calculate overall risk
        if results['suspicious_images'] > 0:
            results['overall_risk'] = 'High'
        elif len(results['impersonated_brands']) > 0:
            results['overall_risk'] = 'Medium'
        
        return results
    
    def get_image_risk_score(self, analysis_results):
        """
        Calculate risk score based on image analysis
        Returns: 0.0 to 1.0 (0 = safe, 1 = malicious)
        """
        score = 0.0
        
        # Suspicious images
        suspicious_count = analysis_results.get('suspicious_images', 0)
        total_images = analysis_results.get('total_images', 0)
        
        if total_images > 0:
            score += min(0.3, (suspicious_count / total_images) * 0.3)
        
        # Brand impersonation
        impersonated_brands = analysis_results.get('impersonated_brands', [])
        if len(impersonated_brands) > 0:
            score += min(0.4, len(impersonated_brands) * 0.15)
        
        # High-risk brands being impersonated
        high_risk_brands = ['paypal', 'apple', 'microsoft', 'bank', 'irs']
        for brand in impersonated_brands:
            if brand in high_risk_brands:
                score += 0.2
        
        return min(1.0, score)



