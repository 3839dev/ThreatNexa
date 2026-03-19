"""
ThreatNexa - IP Scanner Service
"""

import ipaddress
import requests
from datetime import datetime
from typing import Optional
from app.security import decrypt_api_key


# Country code to flag emoji mapping
def get_country_flag(country_code: str) -> str:
    """Convert country code to flag emoji"""
    if not country_code or len(country_code) != 2:
        return ''
    
    # Convert to regional indicator symbols
    return ''.join(chr(127397 + ord(c)) for c in country_code.upper())


def validate_ip(ip_str: str) -> bool:
    """Validate if string is a valid IP address"""
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def get_risk_level(score: int) -> str:
    """Determine risk level from score"""
    if score >= 75:
        return 'HIGH'
    elif score >= 30:
        return 'MEDIUM'
    elif score > 0:
        return 'LOW'
    return 'UNKNOWN'


class IPScanner:
    """IP threat intelligence scanner"""
    
    def __init__(self, abuseipdb_key: str = None, virustotal_key: str = None, otx_key: str = None):
        self.abuseipdb_key = abuseipdb_key
        self.virustotal_key = virustotal_key
        self.otx_key = otx_key
        self.timeout = 10
    
    def scan_with_abuseipdb(self, ip: str) -> Optional[dict]:
        """Scan IP using AbuseIPDB API"""
        if not self.abuseipdb_key:
            return None
        
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {
                'Accept': 'application/json',
                'Key': self.abuseipdb_key
            }
            params = {
                'ipAddress': ip,
                'maxAgeInDays': 90
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json().get('data', {})
                return {
                    'ip': ip,
                    'source': 'abuseipdb',
                    'risk_score': data.get('abuseConfidenceScore', 0),
                    'risk_level': get_risk_level(data.get('abuseConfidenceScore', 0)),
                    'country_code': data.get('countryCode', ''),
                    'country_name': data.get('countryName', 'Unknown'),
                    'isp': data.get('isp', 'Unknown'),
                    'abuse_confidence': data.get('abuseConfidenceScore', 0),
                    'total_reports': data.get('totalReports', 0),
                    'is_whitelisted': data.get('isWhitelisted', False),
                    'domain': data.get('domain', ''),
                    'success': True
                }
            elif response.status_code == 429:
                return {'error': 'rate_limit', 'message': 'AbuseIPDB rate limit exceeded'}
            else:
                return {'error': 'api_error', 'message': f'AbuseIPDB error: {response.status_code}'}
                
        except requests.exceptions.Timeout:
            return {'error': 'timeout', 'message': 'AbuseIPDB request timed out'}
        except Exception as e:
            return {'error': 'exception', 'message': str(e)}
    
    def scan_with_virustotal(self, ip: str) -> Optional[dict]:
        """Scan IP using VirusTotal API"""
        if not self.virustotal_key:
            return None
        
        try:
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
            headers = {
                'x-apikey': self.virustotal_key
            }
            
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                # Calculate score based on VT results
                total = malicious + suspicious + stats.get('harmless', 0) + stats.get('undetected', 0)
                score = int((malicious * 100 + suspicious * 50) / max(total, 1))
                
                return {
                    'ip': ip,
                    'source': 'virustotal',
                    'vt_malicious': malicious,
                    'vt_suspicious': suspicious,
                    'vt_harmless': stats.get('harmless', 0),
                    'vt_undetected': stats.get('undetected', 0),
                    'risk_score': min(score, 100),
                    'country_code': data.get('country', ''),
                    'as_owner': data.get('as_owner', ''),
                    'success': True
                }
            elif response.status_code == 429:
                return {'error': 'rate_limit', 'message': 'VirusTotal rate limit exceeded'}
            else:
                return {'error': 'api_error', 'message': f'VirusTotal error: {response.status_code}'}
                
        except requests.exceptions.Timeout:
            return {'error': 'timeout', 'message': 'VirusTotal request timed out'}
        except Exception as e:
            return {'error': 'exception', 'message': str(e)}
    
    def scan_with_otx(self, ip: str) -> Optional[dict]:
        """Scan IP using AlienVault OTX API (fallback)"""
        if not self.otx_key:
            return None
        
        try:
            url = f'https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general'
            headers = {
                'X-OTX-API-KEY': self.otx_key
            }
            
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                pulse_count = data.get('pulse_info', {}).get('count', 0)
                
                # OTX scoring: min(pulse_count * 10, 100)
                score = min(pulse_count * 10, 100)
                
                return {
                    'ip': ip,
                    'source': 'otx',
                    'risk_score': score,
                    'risk_level': get_risk_level(score),
                    'pulse_count': pulse_count,
                    'country_code': data.get('country_code', ''),
                    'country_name': data.get('country_name', 'Unknown'),
                    'success': True
                }
            else:
                return {'error': 'api_error', 'message': f'OTX error: {response.status_code}'}
                
        except Exception as e:
            return {'error': 'exception', 'message': str(e)}
    
    def scan_ip(self, ip: str) -> dict:
        """
        Scan a single IP using available APIs
        Primary: AbuseIPDB
        Fallback: OTX if AbuseIPDB fails
        Also fetch VT data if available
        """
        result = {
            'ip': ip,
            'risk_score': 0,
            'risk_level': 'UNKNOWN',
            'country_code': '',
            'country_name': 'Unknown',
            'country_flag': '',
            'isp': '',
            'abuse_confidence': 0,
            'vt_malicious': 0,
            'vt_suspicious': 0,
            'vt_harmless': 0,
            'vt_undetected': 0,
            'source': 'none',
            'success': False
        }
        
        # Try AbuseIPDB first
        abuseipdb_result = self.scan_with_abuseipdb(ip)
        
        if abuseipdb_result and abuseipdb_result.get('success'):
            result.update(abuseipdb_result)
            result['success'] = True
        elif abuseipdb_result and abuseipdb_result.get('error'):
            # Fallback to OTX
            otx_result = self.scan_with_otx(ip)
            if otx_result and otx_result.get('success'):
                result.update(otx_result)
                result['success'] = True
        
        # Try to get VirusTotal data
        vt_result = self.scan_with_virustotal(ip)
        if vt_result and vt_result.get('success'):
            result['vt_malicious'] = vt_result.get('vt_malicious', 0)
            result['vt_suspicious'] = vt_result.get('vt_suspicious', 0)
            result['vt_harmless'] = vt_result.get('vt_harmless', 0)
            result['vt_undetected'] = vt_result.get('vt_undetected', 0)
            
            # If no country info yet, use VT
            if not result['country_code'] and vt_result.get('country_code'):
                result['country_code'] = vt_result['country_code']
        
        # Add country flag
        if result['country_code']:
            result['country_flag'] = get_country_flag(result['country_code'])
        
        # Ensure risk level is set
        if result['risk_score'] > 0:
            result['risk_level'] = get_risk_level(result['risk_score'])
        
        return result


def process_bulk_ips(ip_list: list, abuseipdb_key: str, virustotal_key: str, otx_key: str) -> dict:
    """
    Process a list of IPs and return results with repeated IP detection
    """
    # Count IP occurrences
    ip_counts = {}
    valid_ips = []
    invalid_ips = []
    
    for ip in ip_list:
        ip = ip.strip()
        if not ip:
            continue
        
        if validate_ip(ip):
            valid_ips.append(ip)
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        else:
            invalid_ips.append(ip)
    
    # Find repeated IPs
    repeated_ips = {ip: count for ip, count in ip_counts.items() if count > 1}
    
    # Get unique IPs for scanning
    unique_ips = list(set(valid_ips))
    
    # Initialize scanner
    scanner = IPScanner(
        abuseipdb_key=decrypt_api_key(abuseipdb_key) if abuseipdb_key else None,
        virustotal_key=decrypt_api_key(virustotal_key) if virustotal_key else None,
        otx_key=decrypt_api_key(otx_key) if otx_key else None
    )
    
    # Scan each unique IP
    results = []
    for ip in unique_ips:
        result = scanner.scan_ip(ip)
        result['is_repeated'] = ip in repeated_ips
        result['repeat_count'] = ip_counts.get(ip, 1)
        results.append(result)
    
    # Calculate statistics
    high_count = sum(1 for r in results if r['risk_level'] == 'HIGH')
    medium_count = sum(1 for r in results if r['risk_level'] == 'MEDIUM')
    low_count = sum(1 for r in results if r['risk_level'] == 'LOW')
    unknown_count = sum(1 for r in results if r['risk_level'] == 'UNKNOWN')
    
    return {
        'results': results,
        'total_ips': len(valid_ips),
        'unique_ips': len(unique_ips),
        'invalid_ips': invalid_ips,
        'repeated_ips': repeated_ips,
        'high_count': high_count,
        'medium_count': medium_count,
        'low_count': low_count,
        'unknown_count': unknown_count,
        'timestamp': datetime.utcnow().isoformat()
    }
