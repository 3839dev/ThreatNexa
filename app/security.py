"""
ThreatNexa - Security Utilities
"""

import os
import re
import bcrypt
from base64 import urlsafe_b64encode, urlsafe_b64decode
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from dotenv import load_dotenv

load_dotenv('config/app_config.env')


def get_encryption_key():
    """Get or generate encryption key for API keys"""
    key_str = os.environ.get('ENCRYPTION_KEY', '')
    if not key_str:
        key_str = Fernet.generate_key().decode()
    
    # Derive a proper Fernet key from the string
    salt = b'threatnexa_salt_v1'
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = urlsafe_b64encode(kdf.derive(key_str.encode()))
    return key


def encrypt_api_key(api_key: str) -> str:
    """Encrypt an API key for storage"""
    if not api_key:
        return ''
    
    fernet = Fernet(get_encryption_key())
    encrypted = fernet.encrypt(api_key.encode())
    return encrypted.decode()


def decrypt_api_key(encrypted_key: str) -> str:
    """Decrypt an API key from storage"""
    if not encrypted_key:
        return ''
    
    try:
        fernet = Fernet(get_encryption_key())
        decrypted = fernet.decrypt(encrypted_key.encode())
        return decrypted.decode()
    except Exception:
        return ''


def hash_password(password: str) -> str:
    """Hash a password using bcrypt"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its hash"""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
    except Exception:
        return False


def validate_password(password: str, settings=None) -> tuple[bool, str]:
    """
    Validate password against security policy
    Returns (is_valid, error_message)
    """
    min_length = 8
    require_special = True
    require_uppercase = True
    require_number = True
    
    if settings:
        min_length = settings.min_password_length
        require_special = settings.require_special_char
        require_uppercase = settings.require_uppercase
        require_number = settings.require_number
    
    if len(password) < min_length:
        return False, f"Password must be at least {min_length} characters"
    
    if require_uppercase and not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    
    if require_number and not re.search(r'[0-9]', password):
        return False, "Password must contain at least one number"
    
    if require_special and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain at least one special character"
    
    return True, ""


def mask_api_key(api_key: str) -> str:
    """Mask API key for display (show first 4 and last 4 characters with ellipsis)"""
    if not api_key or len(api_key) < 10:
        return '****'
    return f"{api_key[:4]}...{api_key[-4:]}"


def sanitize_input(text: str) -> str:
    """Sanitize user input to prevent XSS"""
    if not text:
        return ''
    
    # Replace dangerous characters
    replacements = {
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#x27;',
        '&': '&amp;',
    }
    
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)
    
    return text
