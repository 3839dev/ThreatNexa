"""
ThreatNexa - Database Models
"""

from datetime import datetime
import hashlib
from flask_login import UserMixin
from app import db


class User(UserMixin, db.Model):
    """User model with RBAC support"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='USER', nullable=False)  # USER, ADMIN, MAIN_ADMIN, SUPER_ADMIN
    is_approved = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    rejection_reason = db.Column(db.Text, nullable=True)
    # Encrypted role details (JSON with permissions)
    role_details = db.Column(db.Text, nullable=True)  # Encrypted field
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    # Password reset fields
    password_reset_token = db.Column(db.String(100), nullable=True, index=True)
    password_reset_expiry = db.Column(db.DateTime, nullable=True)
    # Password management
    password_last_changed = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    api_keys = db.relationship('APIKey', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    ip_scans = db.relationship('IPScanResult', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    hash_scans = db.relationship('HashScanResult', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    
    def is_admin(self):
        return self.role in ['ADMIN', 'MAIN_ADMIN', 'SUPER_ADMIN']
    
    def is_main_admin(self):
        return self.role == 'MAIN_ADMIN'
    
    def is_super_admin(self):
        return self.role == 'SUPER_ADMIN'
    
    def can_access_tools(self):
        return self.is_approved and self.is_active


class APIKey(db.Model):
    """Encrypted API keys for each user"""
    __tablename__ = 'api_keys'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    service = db.Column(db.String(50), nullable=False)  # abuseipdb, virustotal, otx
    encrypted_key = db.Column(db.Text, nullable=False)
    is_verified = db.Column(db.Boolean, default=False)
    last_verified = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    __table_args__ = (db.UniqueConstraint('user_id', 'service', name='unique_user_service'),)


class IPScanResult(db.Model):
    """IP scan results storage"""
    __tablename__ = 'ip_scan_results'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    risk_score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(20), default='UNKNOWN')  # HIGH, MEDIUM, LOW, UNKNOWN
    country_code = db.Column(db.String(10), nullable=True)
    country_name = db.Column(db.String(100), nullable=True)
    domain = db.Column(db.String(255), nullable=True)  # Domain name from AbuseIPDB
    isp = db.Column(db.String(200), nullable=True)
    abuse_confidence = db.Column(db.Integer, nullable=True)
    vt_malicious = db.Column(db.Integer, default=0)
    vt_suspicious = db.Column(db.Integer, default=0)
    vt_harmless = db.Column(db.Integer, default=0)
    vt_undetected = db.Column(db.Integer, default=0)
    source = db.Column(db.String(50), default='abuseipdb')  # abuseipdb, virustotal, otx
    is_repeated = db.Column(db.Boolean, default=False)
    scan_batch_id = db.Column(db.String(50), nullable=True, index=True)
    raw_data = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class HashScanResult(db.Model):
    """File hash scan results"""
    __tablename__ = 'hash_scan_results'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    filename = db.Column(db.String(255), nullable=True)
    md5 = db.Column(db.String(32), nullable=True, index=True)
    sha1 = db.Column(db.String(40), nullable=True, index=True)
    sha256 = db.Column(db.String(64), nullable=True, index=True)
    sha512 = db.Column(db.String(128), nullable=True)
    file_size = db.Column(db.Integer, nullable=True)
    seen_before = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class AuditLog(db.Model):
    """Tamper-proof audit logs with hash chaining"""
    __tablename__ = 'audit_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    username = db.Column(db.String(80), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    target_type = db.Column(db.String(50), nullable=True)  # user, setting, scan, etc.
    target_id = db.Column(db.Integer, nullable=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(500), nullable=True)
    previous_hash = db.Column(db.String(64), nullable=True)
    entry_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    @staticmethod
    def create_entry(user_id, username, action, target_type=None, target_id=None, 
                     details=None, ip_address=None, user_agent=None):
        """Create a new audit log entry with hash chain"""
        # Get previous hash
        last_entry = AuditLog.query.order_by(AuditLog.id.desc()).first()
        previous_hash = last_entry.entry_hash if last_entry else '0' * 64
        
        # Create entry data string
        entry_data = f"{user_id}|{username}|{action}|{target_type}|{target_id}|{details}|{datetime.utcnow().isoformat()}|{previous_hash}"
        entry_hash = hashlib.sha256(entry_data.encode()).hexdigest()
        
        entry = AuditLog(
            user_id=user_id,
            username=username,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip_address=ip_address,
            user_agent=user_agent,
            previous_hash=previous_hash,
            entry_hash=entry_hash
        )
        db.session.add(entry)
        return entry


class SystemSettings(db.Model):
    """Global system settings"""
    __tablename__ = 'system_settings'
    
    id = db.Column(db.Integer, primary_key=True)
    signup_enabled = db.Column(db.Boolean, default=True)
    maintenance_mode = db.Column(db.Boolean, default=False)
    emergency_mode = db.Column(db.Boolean, default=False)
    session_timeout = db.Column(db.Integer, default=30)  # minutes
    min_password_length = db.Column(db.Integer, default=8)
    require_special_char = db.Column(db.Boolean, default=True)
    require_uppercase = db.Column(db.Boolean, default=True)
    require_number = db.Column(db.Boolean, default=True)
    rate_limit_login = db.Column(db.String(20), default='5/minute')
    rate_limit_scan = db.Column(db.String(20), default='10/minute')
    # Email settings
    email_enabled = db.Column(db.Boolean, default=False)
    smtp_server = db.Column(db.String(255), nullable=True)
    smtp_port = db.Column(db.Integer, default=587)
    smtp_username = db.Column(db.String(255), nullable=True)
    smtp_password = db.Column(db.String(255), nullable=True)  # Encrypted
    smtp_from_email = db.Column(db.String(255), nullable=True)
    smtp_use_tls = db.Column(db.Boolean, default=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SecurityScanResult(db.Model):
    """Platform self-security scan results"""
    __tablename__ = 'security_scan_results'
    
    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(50), nullable=False)  # weekly, manual
    overall_score = db.Column(db.Integer, default=0)  # 0-100
    severity = db.Column(db.String(20), default='INFO')  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    issues_count = db.Column(db.Integer, default=0)
    issues_data = db.Column(db.Text, nullable=True)  # JSON
    recommendations = db.Column(db.Text, nullable=True)  # JSON
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class ScanBatch(db.Model):
    """Track scan batches for bulk operations"""
    __tablename__ = 'scan_batches'
    
    id = db.Column(db.Integer, primary_key=True)
    batch_id = db.Column(db.String(50), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    total_ips = db.Column(db.Integer, default=0)
    processed_ips = db.Column(db.Integer, default=0)
    high_risk_count = db.Column(db.Integer, default=0)
    medium_risk_count = db.Column(db.Integer, default=0)
    low_risk_count = db.Column(db.Integer, default=0)
    unknown_count = db.Column(db.Integer, default=0)
    repeated_count = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default='pending')  # pending, processing, completed, failed
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    completed_at = db.Column(db.DateTime, nullable=True)
