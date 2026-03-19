"""
ThreatNexa - File Hash Checker Service
"""

import hashlib
from typing import Optional
from io import BytesIO


def calculate_hashes(file_data: bytes) -> dict:
    """Calculate multiple hash types for file data"""
    return {
        'md5': hashlib.md5(file_data).hexdigest(),
        'sha1': hashlib.sha1(file_data).hexdigest(),
        'sha256': hashlib.sha256(file_data).hexdigest(),
        'sha512': hashlib.sha512(file_data).hexdigest(),
        'size': len(file_data)
    }


def calculate_hash_from_string(hash_string: str) -> dict:
    """Identify and return hash type based on string length"""
    hash_string = hash_string.strip().lower()
    
    result = {
        'input': hash_string,
        'hash_type': 'unknown',
        'md5': None,
        'sha1': None,
        'sha256': None,
        'sha512': None
    }
    
    # Validate hex characters
    if not all(c in '0123456789abcdef' for c in hash_string):
        result['error'] = 'Invalid hash: contains non-hexadecimal characters'
        return result
    
    # Identify hash type by length
    length = len(hash_string)
    
    if length == 32:
        result['hash_type'] = 'MD5'
        result['md5'] = hash_string
    elif length == 40:
        result['hash_type'] = 'SHA1'
        result['sha1'] = hash_string
    elif length == 64:
        result['hash_type'] = 'SHA256'
        result['sha256'] = hash_string
    elif length == 128:
        result['hash_type'] = 'SHA512'
        result['sha512'] = hash_string
    else:
        result['error'] = f'Unknown hash length: {length} characters'
    
    return result


def check_hash_in_history(db, user_id: int, hash_value: str) -> bool:
    """Check if a hash has been seen before in user's history"""
    from app.models import HashScanResult
    
    # Check all hash types
    existing = HashScanResult.query.filter(
        HashScanResult.user_id == user_id
    ).filter(
        (HashScanResult.md5 == hash_value) |
        (HashScanResult.sha1 == hash_value) |
        (HashScanResult.sha256 == hash_value) |
        (HashScanResult.sha512 == hash_value)
    ).first()
    
    return existing is not None


def check_hash_globally(db, hash_value: str) -> dict:
    """Check if a hash exists in global scan history"""
    from app.models import HashScanResult
    
    existing = HashScanResult.query.filter(
        (HashScanResult.md5 == hash_value) |
        (HashScanResult.sha1 == hash_value) |
        (HashScanResult.sha256 == hash_value) |
        (HashScanResult.sha512 == hash_value)
    ).first()
    
    if existing:
        return {
            'seen_before': True,
            'first_seen': existing.created_at.isoformat(),
            'filename': existing.filename
        }
    
    return {'seen_before': False}


class HashChecker:
    """File hash checker with history comparison"""
    
    def __init__(self, db, user_id: int):
        self.db = db
        self.user_id = user_id
    
    def process_file(self, file_data: bytes, filename: str = None) -> dict:
        """Process a file and calculate all hashes"""
        hashes = calculate_hashes(file_data)
        
        # Check if any hash was seen before
        seen_before = (
            check_hash_in_history(self.db, self.user_id, hashes['md5']) or
            check_hash_in_history(self.db, self.user_id, hashes['sha1']) or
            check_hash_in_history(self.db, self.user_id, hashes['sha256'])
        )
        
        return {
            'filename': filename,
            'md5': hashes['md5'],
            'sha1': hashes['sha1'],
            'sha256': hashes['sha256'],
            'sha512': hashes['sha512'],
            'size': hashes['size'],
            'seen_before': seen_before,
            'success': True
        }
    
    def process_hash_string(self, hash_string: str) -> dict:
        """Process a pasted hash string"""
        result = calculate_hash_from_string(hash_string)
        
        if 'error' in result:
            return result
        
        # Check if seen before
        hash_value = hash_string.strip().lower()
        seen_info = check_hash_globally(self.db, hash_value)
        
        result['seen_before'] = seen_info['seen_before']
        if seen_info['seen_before']:
            result['first_seen'] = seen_info.get('first_seen')
            result['original_filename'] = seen_info.get('filename')
        
        result['success'] = True
        return result
    
    def save_result(self, result: dict) -> bool:
        """Save hash scan result to database"""
        from app.models import HashScanResult
        
        try:
            record = HashScanResult(
                user_id=self.user_id,
                filename=result.get('filename'),
                md5=result.get('md5'),
                sha1=result.get('sha1'),
                sha256=result.get('sha256'),
                sha512=result.get('sha512'),
                file_size=result.get('size'),
                seen_before=result.get('seen_before', False)
            )
            self.db.session.add(record)
            self.db.session.commit()
            return True
        except Exception:
            self.db.session.rollback()
            return False
