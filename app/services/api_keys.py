"""
ThreatNexa - API Keys Management Service
"""

import requests
from datetime import datetime
from app.security import encrypt_api_key, decrypt_api_key, mask_api_key


class APIKeyManager:
    """Manage user API keys with encryption"""
    
    SERVICES = {
        'abuseipdb': {
            'name': 'AbuseIPDB',
            'description': 'Primary threat intelligence source',
            'test_url': 'https://api.abuseipdb.com/api/v2/check',
            'header': 'Key'
        },
        'virustotal': {
            'name': 'VirusTotal',
            'description': 'Malware and URL analysis',
            'test_url': 'https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8',
            'header': 'x-apikey'
        },
        'otx': {
            'name': 'AlienVault OTX',
            'description': 'Open threat exchange (fallback)',
            'test_url': 'https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general',
            'header': 'X-OTX-API-KEY'
        }
    }
    
    def __init__(self, db, user_id: int):
        self.db = db
        self.user_id = user_id
    
    def get_key(self, service: str):
        """Get API key for a service (encrypted)"""
        from app.models import APIKey
        
        key_record = APIKey.query.filter_by(
            user_id=self.user_id,
            service=service
        ).first()
        
        return key_record
    
    def get_all_keys_status(self) -> dict:
        """Get status of all API keys for user"""
        from app.models import APIKey
        
        status = {}
        
        for service_id, service_info in self.SERVICES.items():
            key_record = APIKey.query.filter_by(
                user_id=self.user_id,
                service=service_id
            ).first()
            
            if key_record:
                status[service_id] = {
                    'name': service_info['name'],
                    'description': service_info['description'],
                    'configured': True,
                    'verified': key_record.is_verified,
                    'last_verified': key_record.last_verified.isoformat() if key_record.last_verified else None,
                    'updated_at': key_record.updated_at.isoformat() if key_record.updated_at else None,
                    'masked_key': mask_api_key(decrypt_api_key(key_record.encrypted_key))
                }
            else:
                status[service_id] = {
                    'name': service_info['name'],
                    'description': service_info['description'],
                    'configured': False,
                    'verified': False,
                    'last_verified': None,
                    'updated_at': None,
                    'masked_key': None
                }
        
        return status
    
    def save_key(self, service: str, api_key: str) -> dict:
        """Save an API key (encrypted)"""
        from app.models import APIKey
        
        if service not in self.SERVICES:
            return {'success': False, 'error': 'Invalid service'}
        
        if not api_key or len(api_key) < 10:
            return {'success': False, 'error': 'Invalid API key'}
        
        encrypted = encrypt_api_key(api_key)
        
        # Check if key exists
        key_record = APIKey.query.filter_by(
            user_id=self.user_id,
            service=service
        ).first()
        
        try:
            if key_record:
                key_record.encrypted_key = encrypted
                key_record.is_verified = False
                key_record.updated_at = datetime.utcnow()
            else:
                key_record = APIKey(
                    user_id=self.user_id,
                    service=service,
                    encrypted_key=encrypted,
                    is_verified=False
                )
                self.db.session.add(key_record)
            
            self.db.session.commit()
            
            return {
                'success': True,
                'message': f'{self.SERVICES[service]["name"]} key saved successfully',
                'masked_key': mask_api_key(api_key)
            }
        except Exception as e:
            self.db.session.rollback()
            return {'success': False, 'error': str(e)}
    
    def test_key(self, service: str) -> dict:
        """Test an API key by making a real API call"""
        from app.models import APIKey
        
        if service not in self.SERVICES:
            return {'success': False, 'error': 'Invalid service'}
        
        key_record = APIKey.query.filter_by(
            user_id=self.user_id,
            service=service
        ).first()
        
        if not key_record:
            return {'success': False, 'error': 'API key not configured'}
        
        api_key = decrypt_api_key(key_record.encrypted_key)
        service_info = self.SERVICES[service]
        
        try:
            headers = {service_info['header']: api_key}
            
            if service == 'abuseipdb':
                params = {'ipAddress': '8.8.8.8', 'maxAgeInDays': 90}
                response = requests.get(service_info['test_url'], headers=headers, params=params, timeout=10)
            else:
                response = requests.get(service_info['test_url'], headers=headers, timeout=10)
            
            if response.status_code == 200:
                key_record.is_verified = True
                key_record.last_verified = datetime.utcnow()
                self.db.session.commit()
                
                return {
                    'success': True,
                    'verified': True,
                    'message': f'{service_info["name"]} key verified successfully'
                }
            elif response.status_code == 401:
                key_record.is_verified = False
                self.db.session.commit()
                return {
                    'success': False,
                    'verified': False,
                    'error': 'Invalid API key - authentication failed'
                }
            elif response.status_code == 429:
                return {
                    'success': False,
                    'error': 'Rate limit exceeded - please try again later'
                }
            else:
                return {
                    'success': False,
                    'error': f'API returned status code {response.status_code}'
                }
                
        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'Request timed out'}
        except requests.exceptions.ConnectionError:
            return {'success': False, 'error': 'Connection error - check your internet'}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def clear_key(self, service: str) -> dict:
        """Remove an API key"""
        from app.models import APIKey
        
        if service not in self.SERVICES:
            return {'success': False, 'error': 'Invalid service'}
        
        try:
            key_record = APIKey.query.filter_by(
                user_id=self.user_id,
                service=service
            ).first()
            
            if key_record:
                self.db.session.delete(key_record)
                self.db.session.commit()
                return {
                    'success': True,
                    'message': f'{self.SERVICES[service]["name"]} key removed'
                }
            
            return {'success': False, 'error': 'Key not found'}
            
        except Exception as e:
            self.db.session.rollback()
            return {'success': False, 'error': str(e)}
    
    def has_required_keys(self) -> bool:
        """Check if user has at least one scan key configured"""
        from app.models import APIKey
        
        # Need at least AbuseIPDB or OTX for scanning
        abuseipdb = APIKey.query.filter_by(user_id=self.user_id, service='abuseipdb').first()
        otx = APIKey.query.filter_by(user_id=self.user_id, service='otx').first()
        
        return bool(abuseipdb or otx)
