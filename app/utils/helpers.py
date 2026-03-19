"""
ThreatNexa - Helper Utilities
"""

import csv
import json
import io
from datetime import datetime
from functools import wraps
from flask import redirect, url_for, flash, request, jsonify
from flask_login import current_user


def admin_required(f):
    """Decorator to require admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('main.login'))
        
        if not current_user.is_admin():
            flash('Admin access required.', 'danger')
            return redirect(url_for('main.dashboard'))
        
        return f(*args, **kwargs)
    return decorated_function


def super_admin_required(f):
    """Decorator to require super admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('main.login'))
        
        if not current_user.is_super_admin():
            flash('Super Admin access required.', 'danger')
            return redirect(url_for('main.dashboard'))
        
        return f(*args, **kwargs)
    return decorated_function


def main_admin_required(f):
    """Decorator to require main admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('main.login'))
        
        if not current_user.is_super_admin() and not current_user.is_main_admin():
            flash('Main Admin access required.', 'danger')
            return redirect(url_for('main.dashboard'))
        
        return f(*args, **kwargs)
    return decorated_function


def approved_required(f):
    """Decorator to require approved user"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('main.login'))
        
        if not current_user.can_access_tools():
            flash('Your account is pending approval or has been disabled.', 'warning')
            return redirect(url_for('main.pending_approval'))
        
        return f(*args, **kwargs)
    return decorated_function


def check_maintenance_mode(f):
    """Decorator to check maintenance mode"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        from app.models import SystemSettings
        settings = SystemSettings.query.first()
        
        if settings and settings.maintenance_mode:
            if not current_user.is_authenticated or not current_user.is_super_admin():
                return jsonify({'error': 'System is under maintenance'}), 503
        
        return f(*args, **kwargs)
    return decorated_function


def check_emergency_mode(f):
    """Decorator to check emergency mode"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        from app.models import SystemSettings
        settings = SystemSettings.query.first()
        
        if settings and settings.emergency_mode:
            if not current_user.is_authenticated or not current_user.is_super_admin():
                flash('System is in emergency lockdown mode.', 'danger')
                return redirect(url_for('main.login'))
        
        return f(*args, **kwargs)
    return decorated_function


def export_to_csv(data: list, fields: list) -> str:
    """Export data to CSV string"""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(data)
    return output.getvalue()


def export_to_json(data: list) -> str:
    """Export data to JSON string"""
    return json.dumps(data, indent=2, default=str)


def format_datetime(dt: datetime) -> str:
    """Format datetime for display"""
    if not dt:
        return 'N/A'
    return dt.strftime('%Y-%m-%d %H:%M:%S UTC')


def get_client_ip() -> str:
    """Get client IP address from request"""
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr or '127.0.0.1'


def log_audit_action(action: str, target_type: str = None, target_id: int = None, details: str = None):
    """Log an audit action"""
    from app import db
    from app.models import AuditLog
    
    try:
        user_id = current_user.id if current_user.is_authenticated else None
        username = current_user.username if current_user.is_authenticated else 'Anonymous'
        
        AuditLog.create_entry(
            user_id=user_id,
            username=username,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip_address=get_client_ip(),
            user_agent=request.headers.get('User-Agent', '')[:500]
        )
        db.session.commit()
    except Exception:
        db.session.rollback()


def paginate_query(query, page: int = 1, per_page: int = 20):
    """Paginate a SQLAlchemy query"""
    return query.paginate(page=page, per_page=per_page, error_out=False)


def get_risk_color(risk_level: str) -> str:
    """Get CSS color class for risk level"""
    colors = {
        'HIGH': 'text-red-500',
        'MEDIUM': 'text-yellow-500',
        'LOW': 'text-green-500',
        'UNKNOWN': 'text-gray-500'
    }
    return colors.get(risk_level, 'text-gray-500')


def get_risk_bg_color(risk_level: str) -> str:
    """Get CSS background color class for risk level"""
    colors = {
        'HIGH': 'bg-red-500/20 border-red-500',
        'MEDIUM': 'bg-yellow-500/20 border-yellow-500',
        'LOW': 'bg-green-500/20 border-green-500',
        'UNKNOWN': 'bg-gray-500/20 border-gray-500'
    }
    return colors.get(risk_level, 'bg-gray-500/20 border-gray-500')
