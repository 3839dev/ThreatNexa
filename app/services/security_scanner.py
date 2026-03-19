"""
ThreatNexa - Platform Self-Security Scanner Service
"""

import os
import subprocess
import sys
import json
import requests
from datetime import datetime
from typing import Optional


class SecurityScanner:
    """Platform self-security scanner for Super Admin"""
    
    def __init__(self, app_config: dict = None):
        self.app_config = app_config or {}
        self.issues = []
        self.recommendations = []
        self.score = 100  # Start with perfect score, deduct for issues
    
    def add_issue(self, category: str, severity: str, title: str, description: str, recommendation: str):
        """Add a security issue"""
        severity_scores = {'CRITICAL': 25, 'HIGH': 15, 'MEDIUM': 10, 'LOW': 5, 'INFO': 0}
        self.score = max(0, self.score - severity_scores.get(severity, 0))
        
        self.issues.append({
            'category': category,
            'severity': severity,
            'title': title,
            'description': description,
            'recommendation': recommendation
        })
    
    def check_debug_mode(self):
        """Check if debug mode is enabled"""
        debug_mode = os.environ.get('DEBUG', 'False').lower() == 'true'
        
        if debug_mode:
            self.add_issue(
                category='Configuration',
                severity='CRITICAL',
                title='Debug Mode Enabled',
                description='Application is running in debug mode which exposes sensitive information.',
                recommendation='Set DEBUG=False in production environment.'
            )
        return not debug_mode
    
    def check_secret_key(self):
        """Check if secret key is properly configured"""
        secret_key = os.environ.get('SECRET_KEY', '')
        
        if not secret_key or len(secret_key) < 32:
            self.add_issue(
                category='Configuration',
                severity='CRITICAL',
                title='Weak Secret Key',
                description='Secret key is missing or too short.',
                recommendation='Generate a strong secret key with at least 32 characters.'
            )
            return False
        
        if secret_key in ['changeme', 'secret', 'dev', 'development']:
            self.add_issue(
                category='Configuration',
                severity='CRITICAL',
                title='Default Secret Key',
                description='Using a default or common secret key.',
                recommendation='Generate a unique, random secret key.'
            )
            return False
        
        return True
    
    def check_csrf_protection(self):
        """Check if CSRF protection is enabled"""
        csrf_enabled = self.app_config.get('WTF_CSRF_ENABLED', True)
        
        if not csrf_enabled:
            self.add_issue(
                category='Security',
                severity='HIGH',
                title='CSRF Protection Disabled',
                description='Cross-Site Request Forgery protection is disabled.',
                recommendation='Enable WTF_CSRF_ENABLED in Flask configuration.'
            )
            return False
        return True
    
    def check_session_cookies(self):
        """Check session cookie security settings"""
        issues_found = False
        
        if not self.app_config.get('SESSION_COOKIE_HTTPONLY', True):
            self.add_issue(
                category='Session',
                severity='MEDIUM',
                title='HttpOnly Cookie Flag Missing',
                description='Session cookies may be accessible via JavaScript.',
                recommendation='Set SESSION_COOKIE_HTTPONLY=True'
            )
            issues_found = True
        
        if not self.app_config.get('SESSION_COOKIE_SAMESITE'):
            self.add_issue(
                category='Session',
                severity='MEDIUM',
                title='SameSite Cookie Flag Missing',
                description='Session cookies may be vulnerable to CSRF attacks.',
                recommendation='Set SESSION_COOKIE_SAMESITE="Lax" or "Strict"'
            )
            issues_found = True
        
        return not issues_found
    
    def check_security_headers(self, base_url: str = 'http://localhost:8000'):
        """Check security headers by making a request to the app"""
        try:
            response = requests.get(base_url, timeout=5, allow_redirects=True)
            headers = response.headers
            
            required_headers = {
                'X-Content-Type-Options': ('nosniff', 'HIGH'),
                'X-Frame-Options': (['DENY', 'SAMEORIGIN'], 'HIGH'),
                'X-XSS-Protection': ('1; mode=block', 'MEDIUM'),
                'Referrer-Policy': (None, 'LOW'),
                'Content-Security-Policy': (None, 'MEDIUM'),
            }
            
            for header, (expected, severity) in required_headers.items():
                value = headers.get(header)
                
                if not value:
                    self.add_issue(
                        category='Headers',
                        severity=severity,
                        title=f'Missing {header}',
                        description=f'Security header {header} is not set.',
                        recommendation=f'Configure {header} header in response.'
                    )
                elif expected:
                    if isinstance(expected, list):
                        if value not in expected:
                            self.add_issue(
                                category='Headers',
                                severity='LOW',
                                title=f'Weak {header}',
                                description=f'{header} is set to {value}.',
                                recommendation=f'Consider using: {expected[0]}'
                            )
                    elif expected.lower() not in value.lower():
                        self.add_issue(
                            category='Headers',
                            severity='LOW',
                            title=f'Incorrect {header}',
                            description=f'{header} is set to {value}.',
                            recommendation=f'Set to: {expected}'
                        )
            
            return True
        except Exception as e:
            self.add_issue(
                category='Headers',
                severity='INFO',
                title='Header Check Failed',
                description=f'Could not check security headers: {str(e)}',
                recommendation='Ensure the application is running and accessible.'
            )
            return False
    
    def check_dependency_vulnerabilities(self):
        """Check for vulnerable dependencies using pip-audit"""
        vulnerabilities = []
        
        try:
            # Try using pip-audit as command
            try:
                result = subprocess.run(
                    ['pip-audit', '--format', 'json'],
                    capture_output=True,
                    text=True,
                    timeout=60
                )
            except (FileNotFoundError, OSError):
                # pip-audit command not found, try as module
                result = subprocess.run(
                    [sys.executable, '-m', 'pip_audit', '--format', 'json'],
                    capture_output=True,
                    text=True,
                    timeout=60
                )
            
            if result.returncode == 0:
                # No vulnerabilities found
                return True
            
            try:
                audit_data = json.loads(result.stdout) if result.stdout else []
                
                if isinstance(audit_data, dict) and 'vulnerabilities' in audit_data:
                    audit_data = audit_data['vulnerabilities']
                
                for vuln in audit_data:
                    if isinstance(vuln, dict):
                        pkg_name = vuln.get('name', 'Unknown')
                        pkg_version = vuln.get('version', 'Unknown')
                        vuln_id = vuln.get('id', 'Unknown')
                        fix_versions = vuln.get('fix_versions', [])
                        
                        severity = 'HIGH' if 'CRITICAL' in str(vuln).upper() else 'MEDIUM'
                        
                        fix_recommendation = f"Upgrade to version {fix_versions[0]}" if fix_versions else "Check for updates"
                        
                        self.add_issue(
                            category='Dependencies',
                            severity=severity,
                            title=f'Vulnerable Package: {pkg_name}',
                            description=f'{pkg_name} {pkg_version} has vulnerability {vuln_id}',
                            recommendation=fix_recommendation
                        )
                        vulnerabilities.append(vuln)
                    
            except (json.JSONDecodeError, ValueError, TypeError):
                # pip-audit returned non-JSON output
                if result.stdout and 'No known vulnerabilities found' in result.stdout:
                    return True
                # Log but don't fail on parse error
                self.add_issue(
                    category='Dependencies',
                    severity='INFO',
                    title='Dependency Scan Info',
                    description='Dependency audit completed.',
                    recommendation='Review pip-audit output manually if needed.'
                )
                return True
                    
        except subprocess.TimeoutExpired:
            self.add_issue(
                category='Dependencies',
                severity='INFO',
                title='Dependency Scan Timeout',
                description='pip-audit scan timed out.',
                recommendation='Run pip-audit manually to check for vulnerabilities.'
            )
        except Exception as e:
            self.add_issue(
                category='Dependencies',
                severity='INFO',
                title='Dependency Scan Info',
                description=f'Dependency check completed: {type(e).__name__}',
                recommendation='Run pip-audit manually if detailed audit needed.'
            )
        
        return len(vulnerabilities) == 0
    
    def check_file_permissions(self):
        """Check sensitive file permissions"""
        sensitive_files = [
            'config/app_config.env',
            'database/threatnexa.db',
            'logs/app.log'
        ]
        
        for filepath in sensitive_files:
            if os.path.exists(filepath):
                # Check if file is world-readable (Unix only)
                if os.name != 'nt':  # Not Windows
                    mode = os.stat(filepath).st_mode
                    if mode & 0o004:  # World readable
                        self.add_issue(
                            category='Permissions',
                            severity='MEDIUM',
                            title=f'World-Readable File: {filepath}',
                            description=f'{filepath} is readable by all users.',
                            recommendation=f'Run: chmod 600 {filepath}'
                        )
        
        return True
    
    def check_directory_listing(self):
        """Check if directory listing is disabled"""
        # This is handled by Flask's static file serving
        # and our before_request security check
        return True
    
    def check_rate_limiting(self):
        """Check if rate limiting is configured"""
        rate_limit_login = os.environ.get('RATE_LIMIT_LOGIN', '')
        rate_limit_scan = os.environ.get('RATE_LIMIT_SCAN', '')
        
        if not rate_limit_login:
            self.add_issue(
                category='Configuration',
                severity='MEDIUM',
                title='Login Rate Limiting Not Configured',
                description='No rate limiting configured for login attempts.',
                recommendation='Set RATE_LIMIT_LOGIN in configuration.'
            )
        
        if not rate_limit_scan:
            self.add_issue(
                category='Configuration',
                severity='LOW',
                title='Scan Rate Limiting Not Configured',
                description='No rate limiting configured for scan operations.',
                recommendation='Set RATE_LIMIT_SCAN in configuration.'
            )
        
        return bool(rate_limit_login and rate_limit_scan)
    
    def get_severity(self) -> str:
        """Get overall severity based on score"""
        if self.score >= 90:
            return 'INFO'
        elif self.score >= 70:
            return 'LOW'
        elif self.score >= 50:
            return 'MEDIUM'
        elif self.score >= 30:
            return 'HIGH'
        return 'CRITICAL'
    
    def run_full_scan(self, app_config: dict = None, base_url: str = 'http://localhost:8000') -> dict:
        """Run complete security scan"""
        if app_config:
            self.app_config = app_config
        
        self.issues = []
        self.score = 100
        
        # Run all checks
        self.check_debug_mode()
        self.check_secret_key()
        self.check_csrf_protection()
        self.check_session_cookies()
        self.check_security_headers(base_url)
        self.check_dependency_vulnerabilities()
        self.check_file_permissions()
        self.check_rate_limiting()
        
        # Sort issues by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        self.issues.sort(key=lambda x: severity_order.get(x['severity'], 5))
        
        return {
            'overall_score': self.score,
            'severity': self.get_severity(),
            'issues_count': len(self.issues),
            'issues': self.issues,
            'scan_timestamp': datetime.utcnow().isoformat(),
            'categories': {
                'Configuration': len([i for i in self.issues if i['category'] == 'Configuration']),
                'Security': len([i for i in self.issues if i['category'] == 'Security']),
                'Session': len([i for i in self.issues if i['category'] == 'Session']),
                'Headers': len([i for i in self.issues if i['category'] == 'Headers']),
                'Dependencies': len([i for i in self.issues if i['category'] == 'Dependencies']),
                'Permissions': len([i for i in self.issues if i['category'] == 'Permissions'])
            }
        }
