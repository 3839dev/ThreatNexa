"""
ThreatNexa - Flask Routes
"""

import uuid
import json
from datetime import datetime
from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify, Response
from flask_login import login_user, logout_user, login_required, current_user
from app import db, limiter
from app.models import (
    User, APIKey, IPScanResult, HashScanResult, AuditLog, 
    SystemSettings, SecurityScanResult, ScanBatch
)
from app.security import hash_password, verify_password, validate_password
from app.services.ip_scanner import process_bulk_ips, validate_ip
from app.services.hash_checker import HashChecker
from app.services.api_keys import APIKeyManager
from app.services.security_scanner import SecurityScanner
from app.utils.helpers import (
    admin_required, super_admin_required, approved_required,
    log_audit_action, export_to_csv, export_to_json, get_client_ip
)

main_bp = Blueprint('main', __name__)


# ============================================================================
# Authentication Routes
# ============================================================================

@main_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    """User login"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    settings = SystemSettings.query.first()
    
    # Check maintenance mode for non-authenticated users
    if settings and settings.maintenance_mode:
        flash('The platform is currently in maintenance mode. Please try again later.', 'warning')
        return render_template('auth.html', mode='login', email_enabled=settings.email_enabled if settings else False)
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        user = User.query.filter(
            (User.username == username) | (User.email == username)
        ).first()
        
        if user and verify_password(password, user.password_hash):
            # Check maintenance mode - allow SUPER_ADMIN and MAIN_ADMIN to login
            if settings and settings.maintenance_mode and not user.role in ['SUPER_ADMIN', 'MAIN_ADMIN']:
                flash('The platform is currently in maintenance mode. Only administrators can access.', 'danger')
                log_audit_action('LOGIN_BLOCKED', 'user', user.id, 'Maintenance mode active')
                return render_template('auth.html', mode='login', email_enabled=settings.email_enabled if settings else False)
            
            if not user.is_active:
                flash('Your account has been disabled.', 'danger')
                log_audit_action('LOGIN_BLOCKED', 'user', user.id, 'Account disabled')
                return render_template('auth.html', mode='login', email_enabled=settings.email_enabled if settings else False)
            
            login_user(user, remember=True)
            user.last_login = datetime.utcnow()
            db.session.commit()
            
            log_audit_action('LOGIN_SUCCESS', 'user', user.id)
            
            # Check if password is older than 60 days
            if user.password_last_changed:
                days_since_change = (datetime.utcnow() - user.password_last_changed).days
                if days_since_change >= 60:
                    flash('Your password has not been changed for 60 days. Please update it for security.', 'warning')
                    return redirect(url_for('main.change_password'))
            
            if not user.is_approved and not user.is_admin():
                return redirect(url_for('main.pending_approval'))
            
            return redirect(url_for('main.dashboard'))
        
        flash('Invalid username or password.', 'danger')
        log_audit_action('LOGIN_FAILED', details=f'Username: {username}')
    
    return render_template('auth.html', mode='login', email_enabled=settings.email_enabled if settings else False)


@main_bp.route('/forgot-password', methods=['GET', 'POST'])
@limiter.limit("3 per minute")
def forgot_password():
    """Forgot password page"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    # Check if email is enabled
    settings = SystemSettings.query.first()
    if not settings or not settings.email_enabled:
        flash('Password reset via email is not enabled. Please contact an administrator.', 'warning')
        return redirect(url_for('main.login'))
    
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        
        user = User.query.filter_by(email=email).first()
        if user:
            # Generate reset token
            import secrets
            from datetime import timedelta
            
            token = secrets.token_urlsafe(32)
            user.password_reset_token = token
            user.password_reset_expiry = datetime.utcnow() + timedelta(hours=1)
            db.session.commit()
            
            # Send email
            try:
                send_password_reset_email(user, token, settings)
                log_audit_action('PASSWORD_RESET_REQUESTED', 'user', user.id)
            except Exception as e:
                flash('Failed to send reset email. Please try again later.', 'danger')
                return render_template('auth.html', mode='forgot_password')
        
        # Always show success message to prevent email enumeration
        flash('If an account with that email exists, a password reset link has been sent.', 'success')
        return redirect(url_for('main.login'))
    
    return render_template('auth.html', mode='forgot_password')


@main_bp.route('/reset-password/<token>', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def reset_password(token):
    """Reset password with token"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    user = User.query.filter_by(password_reset_token=token).first()
    
    if not user or not user.password_reset_expiry or user.password_reset_expiry < datetime.utcnow():
        flash('Invalid or expired reset link. Please request a new one.', 'danger')
        return redirect(url_for('main.forgot_password'))
    
    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('auth.html', mode='reset_password', token=token)
        
        settings = SystemSettings.query.first()
        is_valid, pwd_error = validate_password(password, settings)
        if not is_valid:
            flash(pwd_error, 'danger')
            return render_template('auth.html', mode='reset_password', token=token)
        
        # Update password
        user.password_hash = hash_password(password)
        user.password_reset_token = None
        user.password_reset_expiry = None
        db.session.commit()
        
        log_audit_action('PASSWORD_RESET_COMPLETED', 'user', user.id)
        
        flash('Your password has been reset. You can now log in.', 'success')
        return redirect(url_for('main.login'))
    
    return render_template('auth.html', mode='reset_password', token=token)


def send_password_reset_email(user, token, settings):
    """Send password reset email"""
    import smtplib
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart
    from flask import url_for
    from app.security import decrypt_api_key
    
    reset_url = url_for('main.reset_password', token=token, _external=True)
    
    msg = MIMEMultipart('alternative')
    msg['Subject'] = 'ThreatNexa - Password Reset Request'
    msg['From'] = settings.smtp_from_email or settings.smtp_username
    msg['To'] = user.email
    
    text_content = f"""
Hello {user.username},

You requested a password reset for your ThreatNexa account.

Click the link below to reset your password:
{reset_url}

This link will expire in 1 hour.

If you did not request this reset, please ignore this email.

- ThreatNexa Security Team
"""
    
    html_content = f"""
<html>
<body style="font-family: Arial, sans-serif; background-color: #1a1a2e; color: #ffffff; padding: 20px;">
    <div style="max-width: 600px; margin: 0 auto; background-color: #16213e; border-radius: 10px; padding: 30px;">
        <h2 style="color: #00d9ff;">ThreatNexa Password Reset</h2>
        <p>Hello <strong>{user.username}</strong>,</p>
        <p>You requested a password reset for your ThreatNexa account.</p>
        <p style="margin: 30px 0;">
            <a href="{reset_url}" style="background: linear-gradient(to right, #00d9ff, #a855f7); color: white; padding: 12px 30px; text-decoration: none; border-radius: 8px; font-weight: bold;">
                Reset Password
            </a>
        </p>
        <p style="color: #888;">This link will expire in 1 hour.</p>
        <p style="color: #888;">If you did not request this reset, please ignore this email.</p>
        <hr style="border-color: #333; margin: 20px 0;">
        <p style="color: #666; font-size: 12px;">ThreatNexa Security Team</p>
    </div>
</body>
</html>
"""
    
    msg.attach(MIMEText(text_content, 'plain'))
    msg.attach(MIMEText(html_content, 'html'))
    
    smtp_password = decrypt_api_key(settings.smtp_password) if settings.smtp_password else ''
    
    if settings.smtp_use_tls:
        server = smtplib.SMTP(settings.smtp_server, settings.smtp_port, timeout=10)
        server.starttls()
    else:
        server = smtplib.SMTP_SSL(settings.smtp_server, settings.smtp_port, timeout=10)
    
    server.login(settings.smtp_username, smtp_password)
    server.sendmail(msg['From'], [user.email], msg.as_string())
    server.quit()


@main_bp.route('/signup', methods=['GET', 'POST'])
@limiter.limit("3 per minute")
def signup():
    """User registration"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    settings = SystemSettings.query.first()
    if settings and not settings.signup_enabled:
        flash('Registration is currently disabled.', 'warning')
        return redirect(url_for('main.login'))
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        # Validation
        errors = []
        
        if len(username) < 3:
            errors.append('Username must be at least 3 characters.')
        
        if User.query.filter_by(username=username).first():
            errors.append('Username already exists.')
        
        if User.query.filter_by(email=email).first():
            errors.append('Email already registered.')
        
        if password != confirm_password:
            errors.append('Passwords do not match.')
        
        is_valid, pwd_error = validate_password(password, settings)
        if not is_valid:
            errors.append(pwd_error)
        
        if errors:
            for error in errors:
                flash(error, 'danger')
            return render_template('auth.html', mode='signup')
        
        # Create user
        user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role='USER',
            is_approved=False,
            is_active=True
        )
        
        db.session.add(user)
        db.session.commit()
        
        log_audit_action('USER_REGISTERED', 'user', user.id)
        
        flash('Registration successful! Please wait for admin approval.', 'success')
        return redirect(url_for('main.login'))
    
    return render_template('auth.html', mode='signup')


@main_bp.route('/logout')
@login_required
def logout():
    """User logout"""
    log_audit_action('LOGOUT', 'user', current_user.id)
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('main.login'))


@main_bp.route('/change-password', methods=['GET', 'POST'])
@login_required
@approved_required
def change_password():
    """Change password page"""
    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        # Validate current password
        if not verify_password(current_password, current_user.password_hash):
            flash('Current password is incorrect.', 'danger')
            return render_template('change_password.html')
        
        # Validate new password
        settings = SystemSettings.query.first()
        is_valid, pwd_error = validate_password(new_password, settings)
        
        if not is_valid:
            flash(f'Password validation failed: {pwd_error}', 'danger')
            return render_template('change_password.html')
        
        # Check passwords match
        if new_password != confirm_password:
            flash('New passwords do not match.', 'danger')
            return render_template('change_password.html')
        
        # Check if new password is same as old
        if verify_password(new_password, current_user.password_hash):
            flash('New password must be different from current password.', 'danger')
            return render_template('change_password.html')
        
        # Update password
        try:
            current_user.password_hash = hash_password(new_password)
            current_user.password_last_changed = datetime.utcnow()
            db.session.commit()
            
            log_audit_action(
                user_id=current_user.id,
                username=current_user.username,
                action='PASSWORD_CHANGED',
                target_type='user',
                target_id=current_user.id,
                details='User changed their password',
                ip_address=get_client_ip()
            )
            
            flash('Password changed successfully!', 'success')
            return redirect(url_for('main.dashboard'))
        except Exception as e:
            db.session.rollback()
            flash(f'Error updating password: {str(e)}', 'danger')
            return render_template('change_password.html')
    
    return render_template('change_password.html')


@main_bp.route('/settings')
@login_required
@approved_required
def settings():
    """User settings page"""
    return render_template('settings.html')


@main_bp.route('/api/settings/change-username', methods=['POST'])
@login_required
@approved_required
def api_user_change_username():
    """Change own username"""
    data = request.get_json()
    new_username = data.get('new_username', '').strip()
    
    if not new_username or len(new_username) < 3 or len(new_username) > 20:
        return jsonify({'error': 'Username must be 3-20 characters'}), 400
    
    if not all(c.isalnum() or c == '_' for c in new_username):
        return jsonify({'error': 'Username must contain only alphanumeric characters and underscores'}), 400
    
    # Check if username exists
    existing = User.query.filter_by(username=new_username).first()
    if existing and existing.id != current_user.id:
        return jsonify({'error': 'Username already taken'}), 400
    
    try:
        old_username = current_user.username
        current_user.username = new_username
        db.session.commit()
        
        log_audit_action('USERNAME_CHANGED', 'user', current_user.id, f'{old_username} -> {new_username}')
        
        return jsonify({'success': True, 'message': 'Username updated'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Error updating username: {str(e)}'}), 500


@main_bp.route('/api/settings/change-password', methods=['POST'])
@login_required
@approved_required
def api_user_change_password():
    """Change own password via API"""
    data = request.get_json()
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    
    # Verify current password
    if not verify_password(current_password, current_user.password_hash):
        return jsonify({'error': 'Current password is incorrect'}), 401
    
    # Validate new password
    settings = SystemSettings.query.first()
    is_valid, pwd_error = validate_password(new_password, settings)
    if not is_valid:
        return jsonify({'error': pwd_error}), 400
    
    # Check if same as old password
    if verify_password(new_password, current_user.password_hash):
        return jsonify({'error': 'New password must be different from current password'}), 400
    
    try:
        current_user.password_hash = hash_password(new_password)
        current_user.password_last_changed = datetime.utcnow()
        db.session.commit()
        
        log_audit_action('PASSWORD_CHANGED', 'user', current_user.id, 'Password changed via API')
        
        return jsonify({'success': True, 'message': 'Password updated'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Error updating password: {str(e)}'}), 500


@main_bp.route('/api/settings/change-email', methods=['POST'])
@login_required
@approved_required
def api_user_change_email():
    """Change own email via API"""
    data = request.get_json()
    new_email = data.get('new_email', '').strip().lower()
    password = data.get('password', '')
    
    # Verify password
    if not verify_password(password, current_user.password_hash):
        return jsonify({'error': 'Password is incorrect'}), 401
    
    # Validate email format
    if '@' not in new_email or '.' not in new_email.split('@')[1]:
        return jsonify({'error': 'Invalid email address'}), 400
    
    # Check if email exists
    existing = User.query.filter_by(email=new_email).first()
    if existing and existing.id != current_user.id:
        return jsonify({'error': 'Email already registered'}), 400
    
    try:
        old_email = current_user.email
        current_user.email = new_email
        db.session.commit()
        
        log_audit_action('EMAIL_CHANGED', 'user', current_user.id, f'{old_email} -> {new_email}')
        
        return jsonify({'success': True, 'message': 'Email updated'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Error updating email: {str(e)}'}), 500


@main_bp.route('/api/settings/delete-account', methods=['POST'])
@login_required
def api_user_delete_account():
    """Delete own user account"""
    user_id = current_user.id
    username = current_user.username
    
    try:
        db.session.delete(current_user)
        db.session.commit()
        
        log_audit_action('ACCOUNT_DELETED', 'user', user_id, f'User {username} deleted their account')
        
        logout_user()
        return jsonify({'success': True, 'message': 'Account deleted'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Error deleting account: {str(e)}'}), 500


@main_bp.route('/api/scan/compare-ips', methods=['POST'])
@login_required
@approved_required
def api_compare_ips():
    """Compare two IP scan results for duplicates"""
    data = request.get_json()
    batch_id_1 = data.get('batch_id_1')
    batch_id_2 = data.get('batch_id_2')
    
    if not batch_id_1 or not batch_id_2:
        return jsonify({'error': 'Two batch IDs required'}), 400
    
    # Get scans from both batches
    batch1_ips = IPScanResult.query.filter(
        IPScanResult.user_id == current_user.id,
        IPScanResult.scan_batch_id == batch_id_1
    ).all()
    
    batch2_ips = IPScanResult.query.filter(
        IPScanResult.user_id == current_user.id,
        IPScanResult.scan_batch_id == batch_id_2
    ).all()
    
    if not batch1_ips or not batch2_ips:
        return jsonify({'error': 'One or both batches not found'}), 404
    
    # Extract IP addresses
    ips1 = {scan.ip_address for scan in batch1_ips}
    ips2 = {scan.ip_address for scan in batch2_ips}
    
    # Find duplicates
    duplicates = ips1 & ips2  # Intersection
    only_in_batch1 = ips1 - ips2
    only_in_batch2 = ips2 - ips1
    
    # Get detailed info for duplicates
    duplicate_details = []
    for ip in duplicates:
        scan1 = next(s for s in batch1_ips if s.ip_address == ip)
        scan2 = next(s for s in batch2_ips if s.ip_address == ip)
        duplicate_details.append({
            'ip': ip,
            'batch1_risk': scan1.risk_level,
            'batch1_score': scan1.risk_score,
            'batch1_country': scan1.country_name,
            'batch1_isp': scan1.isp,
            'batch2_risk': scan2.risk_level,
            'batch2_score': scan2.risk_score,
            'batch2_country': scan2.country_name,
            'batch2_isp': scan2.isp,
        })
    
    return jsonify({
        'success': True,
        'batch1_total': len(batch1_ips),
        'batch2_total': len(batch2_ips),
        'duplicates_count': len(duplicates),
        'only_in_batch1': len(only_in_batch1),
        'only_in_batch2': len(only_in_batch2),
        'duplicate_ips': sorted(list(duplicates)),
        'duplicate_details': duplicate_details,
        'only_in_batch1_list': sorted(list(only_in_batch1)),
        'only_in_batch2_list': sorted(list(only_in_batch2)),
    })


@main_bp.route('/pending-approval')
@login_required
def pending_approval():
    """Pending approval page"""
    if current_user.is_approved or current_user.is_admin():
        return redirect(url_for('main.dashboard'))
    return render_template('auth.html', mode='pending')


@main_bp.route('/about')
@login_required
@approved_required
def about():
    """About ThreatNexa page"""
    return render_template('about.html')


# ============================================================================
# Dashboard Routes
# ============================================================================

@main_bp.route('/dashboard')
@login_required
@approved_required
def dashboard():
    """Main dashboard"""
    # Check password expiry (60 days)
    if current_user.password_last_changed:
        days_since_change = (datetime.utcnow() - current_user.password_last_changed).days
        if days_since_change >= 60:
            flash('⚠️ Your password is older than 60 days. Please update it for security.', 'warning')
        elif days_since_change >= 50:
            flash('ℹ️ Your password will need to be changed in 10 days.', 'info')
    
    # Get user stats
    total_scans = IPScanResult.query.filter_by(user_id=current_user.id).count()
    high_risk = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='HIGH').count()
    medium_risk = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='MEDIUM').count()
    low_risk = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='LOW').count()
    
    # Recent scans
    recent_scans = IPScanResult.query.filter_by(user_id=current_user.id)\
        .order_by(IPScanResult.created_at.desc()).limit(10).all()
    
    # Check API keys status
    api_manager = APIKeyManager(db, current_user.id)
    has_keys = api_manager.has_required_keys()
    
    # Get security alerts for super admin
    security_alerts = 0
    if current_user.is_super_admin():
        latest_scan = SecurityScanResult.query.order_by(SecurityScanResult.created_at.desc()).first()
        if latest_scan and latest_scan.issues_count > 0:
            security_alerts = latest_scan.issues_count
    
    return render_template('dashboard.html',
        total_scans=total_scans,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        recent_scans=recent_scans,
        has_keys=has_keys,
        security_alerts=security_alerts
    )


@main_bp.route('/api/dashboard/stats')
@login_required
@approved_required
def dashboard_stats():
    """API endpoint for dashboard statistics"""
    # Risk distribution
    high = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='HIGH').count()
    medium = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='MEDIUM').count()
    low = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='LOW').count()
    unknown = IPScanResult.query.filter_by(user_id=current_user.id, risk_level='UNKNOWN').count()
    
    # Scan trends (last 7 days)
    from sqlalchemy import func
    trends = db.session.query(
        func.date(IPScanResult.created_at).label('date'),
        func.count(IPScanResult.id).label('count')
    ).filter(
        IPScanResult.user_id == current_user.id
    ).group_by(
        func.date(IPScanResult.created_at)
    ).order_by(
        func.date(IPScanResult.created_at).desc()
    ).limit(7).all()
    
    return jsonify({
        'risk_distribution': {
            'high': high,
            'medium': medium,
            'low': low,
            'unknown': unknown
        },
        'trends': [{'date': str(t.date), 'count': t.count} for t in reversed(trends)]
    })


# ============================================================================
# Bulk IP Scan Routes
# ============================================================================

@main_bp.route('/bulk-scan')
@login_required
@approved_required
def bulk_scan():
    """Bulk IP scan page"""
    api_manager = APIKeyManager(db, current_user.id)
    has_keys = api_manager.has_required_keys()
    return render_template('bulk_scan.html', has_keys=has_keys)


@main_bp.route('/api/scan/bulk', methods=['POST'])
@login_required
@approved_required
@limiter.limit("10 per minute")
def api_bulk_scan():
    """API endpoint for bulk IP scanning"""
    data = request.get_json()
    ip_list = data.get('ips', '').strip().split('\n')
    
    if not ip_list or len(ip_list) == 0:
        return jsonify({'error': 'No IPs provided'}), 400
    
    # Get user's API keys
    abuseipdb_key = None
    virustotal_key = None
    otx_key = None
    
    keys = APIKey.query.filter_by(user_id=current_user.id).all()
    for key in keys:
        if key.service == 'abuseipdb':
            abuseipdb_key = key.encrypted_key
        elif key.service == 'virustotal':
            virustotal_key = key.encrypted_key
        elif key.service == 'otx':
            otx_key = key.encrypted_key
    
    if not abuseipdb_key and not otx_key:
        return jsonify({'error': 'Please configure at least AbuseIPDB or OTX API key'}), 400
    
    # Process IPs
    batch_id = str(uuid.uuid4())[:8]
    results = process_bulk_ips(ip_list, abuseipdb_key, virustotal_key, otx_key)
    
    # Save results to database
    for result in results['results']:
        scan_result = IPScanResult(
            user_id=current_user.id,
            ip_address=result['ip'],
            risk_score=result['risk_score'],
            risk_level=result['risk_level'],
            country_code=result.get('country_code', ''),
            country_name=result.get('country_name', ''),
            domain=result.get('domain', ''),
            isp=result.get('isp', ''),
            abuse_confidence=result.get('abuse_confidence', 0),
            vt_malicious=result.get('vt_malicious', 0),
            vt_suspicious=result.get('vt_suspicious', 0),
            vt_harmless=result.get('vt_harmless', 0),
            vt_undetected=result.get('vt_undetected', 0),
            source=result.get('source', 'unknown'),
            is_repeated=result.get('is_repeated', False),
            scan_batch_id=batch_id
        )
        db.session.add(scan_result)
    
    # Create batch record
    batch = ScanBatch(
        batch_id=batch_id,
        user_id=current_user.id,
        total_ips=results['total_ips'],
        processed_ips=len(results['results']),
        high_risk_count=results['high_count'],
        medium_risk_count=results['medium_count'],
        low_risk_count=results['low_count'],
        unknown_count=results['unknown_count'],
        repeated_count=len(results['repeated_ips']),
        status='completed',
        completed_at=datetime.utcnow()
    )
    db.session.add(batch)
    db.session.commit()
    
    log_audit_action('BULK_SCAN', 'scan_batch', None, f'Scanned {len(results["results"])} IPs')
    
    return jsonify(results)


@main_bp.route('/api/scan/export/<format>')
@login_required
@approved_required
def export_scan_results(format):
    """Export scan results"""
    batch_id = request.args.get('batch_id')
    
    query = IPScanResult.query.filter_by(user_id=current_user.id)
    if batch_id:
        query = query.filter_by(scan_batch_id=batch_id)
    
    results = query.order_by(IPScanResult.created_at.desc()).limit(1000).all()
    
    data = [{
        'ip': r.ip_address,
        'risk_score': r.risk_score,
        'risk_level': r.risk_level,
        'country': f"{r.country_name} ({r.country_code})" if r.country_code else '',
        'isp': r.isp,
        'abuse_confidence': r.abuse_confidence,
        'vt_malicious': r.vt_malicious,
        'source': r.source,
        'is_repeated': r.is_repeated,
        'scanned_at': r.created_at.isoformat()
    } for r in results]
    
    if format == 'csv':
        csv_data = export_to_csv(data, ['ip', 'risk_score', 'risk_level', 'country', 'isp', 
                                        'abuse_confidence', 'vt_malicious', 'source', 'is_repeated', 'scanned_at'])
        return Response(
            csv_data,
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename=scan_results_{datetime.now().strftime("%Y%m%d")}.csv'}
        )
    else:
        return Response(
            export_to_json(data),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment; filename=scan_results_{datetime.now().strftime("%Y%m%d")}.json'}
        )


# ============================================================================
# Hash Checker Routes
# ============================================================================

@main_bp.route('/hash-checker')
@login_required
@approved_required
def hash_checker():
    """File hash checker page"""
    recent_hashes = HashScanResult.query.filter_by(user_id=current_user.id)\
        .order_by(HashScanResult.created_at.desc()).limit(10).all()
    return render_template('hash_checker.html', recent_hashes=recent_hashes)


@main_bp.route('/api/hash/check', methods=['POST'])
@login_required
@approved_required
@limiter.limit("20 per minute")
def api_check_hash():
    """API endpoint for hash checking"""
    checker = HashChecker(db, current_user.id)
    
    if 'file' in request.files:
        file = request.files['file']
        if file.filename:
            file_data = file.read()
            result = checker.process_file(file_data, file.filename)
            if result.get('success'):
                checker.save_result(result)
            return jsonify(result)
    
    hash_string = request.form.get('hash', '') or request.get_json().get('hash', '')
    if hash_string:
        result = checker.process_hash_string(hash_string)
        if result.get('success'):
            checker.save_result(result)
        return jsonify(result)
    
    return jsonify({'error': 'No file or hash provided'}), 400


# ============================================================================
# Scan History Routes
# ============================================================================

@main_bp.route('/scan-history')
@login_required
@approved_required
def scan_history():
    """Scan history page"""
    page = request.args.get('page', 1, type=int)
    
    ip_scans = IPScanResult.query.filter_by(user_id=current_user.id)\
        .order_by(IPScanResult.created_at.desc())\
        .paginate(page=page, per_page=20, error_out=False)
    
    hash_scans = HashScanResult.query.filter_by(user_id=current_user.id)\
        .order_by(HashScanResult.created_at.desc()).limit(50).all()
    
    return render_template('scan_history.html', ip_scans=ip_scans, hash_scans=hash_scans)


@main_bp.route('/api/scan-history/clear-ip-scans', methods=['POST'])
@login_required
@approved_required
def clear_ip_scans():
    """Clear all IP scan history for current user"""
    try:
        # Delete all IP scans for current user
        deleted_count = IPScanResult.query.filter_by(user_id=current_user.id).delete()
        db.session.commit()
        
        # Log the action
        log_audit_action(
            user_id=current_user.id,
            username=current_user.username,
            action='CLEAR_IP_HISTORY',
            target_type='scan_data',
            details=f'Cleared {deleted_count} IP scan records',
            ip_address=get_client_ip()
        )
        
        return jsonify({'success': True, 'message': f'Cleared {deleted_count} IP scans'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)}), 500


@main_bp.route('/api/scan-history/clear-hash-scans', methods=['POST'])
@login_required
@approved_required
def clear_hash_scans():
    """Clear all hash scan history for current user"""
    try:
        # Delete all hash scans for current user
        deleted_count = HashScanResult.query.filter_by(user_id=current_user.id).delete()
        db.session.commit()
        
        # Log the action
        log_audit_action(
            user_id=current_user.id,
            username=current_user.username,
            action='CLEAR_HASH_HISTORY',
            target_type='scan_data',
            details=f'Cleared {deleted_count} hash scan records',
            ip_address=get_client_ip()
        )
        
        return jsonify({'success': True, 'message': f'Cleared {deleted_count} hash scans'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)}), 500


@main_bp.route('/api/scan-history/clear-all', methods=['POST'])
@login_required
@approved_required
def clear_all_history():
    """Clear all scan history for current user"""
    try:
        # Delete all scans
        ip_deleted = IPScanResult.query.filter_by(user_id=current_user.id).delete()
        hash_deleted = HashScanResult.query.filter_by(user_id=current_user.id).delete()
        db.session.commit()
        
        total_deleted = ip_deleted + hash_deleted
        
        # Log the action
        log_audit_action(
            user_id=current_user.id,
            username=current_user.username,
            action='CLEAR_ALL_HISTORY',
            target_type='scan_data',
            details=f'Cleared {ip_deleted} IP scans and {hash_deleted} hash scans',
            ip_address=get_client_ip()
        )
        
        return jsonify({'success': True, 'message': f'Cleared all scan history ({total_deleted} records)'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)}), 500


# ============================================================================
# API Keys Routes
# ============================================================================

@main_bp.route('/api-keys')
@login_required
@approved_required
def api_keys():
    """API keys management page"""
    return render_template('api_keys.html')


@main_bp.route('/api/keys/status')
@login_required
@approved_required
def api_keys_status():
    """Get API keys status"""
    manager = APIKeyManager(db, current_user.id)
    return jsonify(manager.get_all_keys_status())


@main_bp.route('/api/keys/save', methods=['POST'])
@login_required
@approved_required
@limiter.limit("10 per minute")
def api_save_key():
    """Save an API key"""
    data = request.get_json()
    service = data.get('service')
    api_key = data.get('api_key')
    
    manager = APIKeyManager(db, current_user.id)
    result = manager.save_key(service, api_key)
    
    if result['success']:
        log_audit_action('API_KEY_SAVED', 'api_key', None, f'Service: {service}')
    
    return jsonify(result)


@main_bp.route('/api/keys/test', methods=['POST'])
@login_required
@approved_required
@limiter.limit("5 per minute")
def api_test_key():
    """Test an API key"""
    data = request.get_json()
    service = data.get('service')
    
    manager = APIKeyManager(db, current_user.id)
    result = manager.test_key(service)
    
    return jsonify(result)


@main_bp.route('/api/keys/clear', methods=['POST'])
@login_required
@approved_required
def api_clear_key():
    """Clear an API key"""
    data = request.get_json()
    service = data.get('service')
    
    manager = APIKeyManager(db, current_user.id)
    result = manager.clear_key(service)
    
    if result['success']:
        log_audit_action('API_KEY_CLEARED', 'api_key', None, f'Service: {service}')
    
    return jsonify(result)


# ============================================================================
# Admin Panel Routes
# ============================================================================

@main_bp.route('/admin')
@login_required
@admin_required
def admin_panel():
    """Admin panel"""
    pending_users = User.query.filter_by(is_approved=False, role='USER').all()
    all_users = User.query.filter(User.role != 'SUPER_ADMIN').order_by(User.created_at.desc()).all()
    
    # Recent audit logs
    audit_logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(50).all()
    
    # Scan statistics
    total_scans = IPScanResult.query.count()
    today_scans = IPScanResult.query.filter(
        IPScanResult.created_at >= datetime.utcnow().replace(hour=0, minute=0, second=0)
    ).count()
    
    return render_template('admin_panel.html',
        pending_users=pending_users,
        all_users=all_users,
        audit_logs=audit_logs,
        total_scans=total_scans,
        today_scans=today_scans
    )


@main_bp.route('/api/admin/approve-user', methods=['POST'])
@login_required
@admin_required
def api_approve_user():
    """Approve a user"""
    data = request.get_json()
    user_id = data.get('user_id')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    user.is_approved = True
    user.rejection_reason = None
    db.session.commit()
    
    log_audit_action('USER_APPROVED', 'user', user_id)
    
    return jsonify({'success': True, 'message': f'User {user.username} approved'})


@main_bp.route('/api/admin/reject-user', methods=['POST'])
@login_required
@admin_required
def api_reject_user():
    """Reject a user"""
    data = request.get_json()
    user_id = data.get('user_id')
    reason = data.get('reason', 'No reason provided')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    user.is_approved = False
    user.rejection_reason = reason
    db.session.commit()
    
    log_audit_action('USER_REJECTED', 'user', user_id, reason)
    
    return jsonify({'success': True, 'message': f'User {user.username} rejected'})


@main_bp.route('/api/admin/toggle-user', methods=['POST'])
@login_required
@admin_required
def api_toggle_user():
    """Enable/disable a user"""
    data = request.get_json()
    user_id = data.get('user_id')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN':
        return jsonify({'error': 'Cannot modify super admin'}), 403
    
    # Admins can only toggle regular users
    if user.role == 'ADMIN' and not current_user.is_super_admin():
        return jsonify({'error': 'Cannot modify admin accounts'}), 403
    
    user.is_active = not user.is_active
    db.session.commit()
    
    action = 'USER_ENABLED' if user.is_active else 'USER_DISABLED'
    log_audit_action(action, 'user', user_id)
    
    return jsonify({
        'success': True, 
        'message': f'User {user.username} {"enabled" if user.is_active else "disabled"}',
        'is_active': user.is_active
    })


# ============================================================================
# Super Admin Panel Routes
# ============================================================================

@main_bp.route('/super-admin')
@login_required
@super_admin_required
def super_admin_panel():
    """Super Admin panel"""
    # All users including admins
    all_users = User.query.order_by(User.created_at.desc()).all()
    
    # System settings
    settings = SystemSettings.query.first()
    if not settings:
        settings = SystemSettings()
        db.session.add(settings)
        db.session.commit()
    
    # Audit logs
    audit_logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(100).all()
    
    # Security scan results
    security_scans = SecurityScanResult.query.order_by(SecurityScanResult.created_at.desc()).limit(10).all()
    
    # Global analytics
    from sqlalchemy import func
    
    top_malicious_ips = db.session.query(
        IPScanResult.ip_address,
        func.count(IPScanResult.id).label('count'),
        func.max(IPScanResult.risk_score).label('max_score')
    ).filter(
        IPScanResult.risk_level == 'HIGH'
    ).group_by(
        IPScanResult.ip_address
    ).order_by(
        func.count(IPScanResult.id).desc()
    ).limit(10).all()
    
    top_countries = db.session.query(
        IPScanResult.country_code,
        IPScanResult.country_name,
        func.count(IPScanResult.id).label('count')
    ).filter(
        IPScanResult.risk_level == 'HIGH',
        IPScanResult.country_code != ''
    ).group_by(
        IPScanResult.country_code,
        IPScanResult.country_name
    ).order_by(
        func.count(IPScanResult.id).desc()
    ).limit(10).all()
    
    return render_template('super_admin_panel.html',
        all_users=all_users,
        settings=settings,
        audit_logs=audit_logs,
        security_scans=security_scans,
        top_malicious_ips=top_malicious_ips,
        top_countries=top_countries
    )


@main_bp.route('/api/superadmin/change-role', methods=['POST'])
@login_required
@super_admin_required
def api_change_role():
    """Change user role"""
    data = request.get_json()
    user_id = data.get('user_id')
    new_role = data.get('role')
    
    if new_role not in ['USER', 'ADMIN', 'MAIN_ADMIN']:
        return jsonify({'error': 'Invalid role'}), 400
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN':
        return jsonify({'error': 'Cannot change super admin role'}), 403
    
    old_role = user.role
    user.role = new_role
    db.session.commit()
    
    log_audit_action('ROLE_CHANGED', 'user', user_id, f'{old_role} -> {new_role}')
    
    return jsonify({'success': True, 'message': f'User {user.username} role changed to {new_role}'})


@main_bp.route('/api/superadmin/change-username', methods=['POST'])
@login_required
@super_admin_required
def api_change_username():
    """Change user username (Super Admin only)"""
    data = request.get_json()
    user_id = data.get('user_id')
    new_username = data.get('username', '').strip()
    
    if not new_username:
        return jsonify({'error': 'Username cannot be empty'}), 400
    
    if len(new_username) < 3 or len(new_username) > 80:
        return jsonify({'error': 'Username must be between 3 and 80 characters'}), 400
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN' and user.id != current_user.id:
        return jsonify({'error': 'Cannot modify other super admin accounts'}), 403
    
    # Check if username already exists
    existing_user = User.query.filter_by(username=new_username).first()
    if existing_user and existing_user.id != user_id:
        return jsonify({'error': 'Username already taken'}), 400
    
    old_username = user.username
    user.username = new_username
    db.session.commit()
    
    log_audit_action(
        user_id=current_user.id,
        username=current_user.username,
        action='USERNAME_CHANGED',
        target_type='user',
        target_id=user_id,
        details=f'Username changed from {old_username} to {new_username}',
        ip_address=get_client_ip()
    )
    
    return jsonify({'success': True, 'message': f'Username changed successfully'})


@main_bp.route('/api/superadmin/change-password', methods=['POST'])
@login_required
@super_admin_required
def api_change_user_password():
    """Change user password (Super Admin only)"""
    data = request.get_json()
    user_id = data.get('user_id')
    new_password = data.get('password', '')
    
    if not new_password:
        return jsonify({'error': 'Password cannot be empty'}), 400
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN' and user.id != current_user.id:
        return jsonify({'error': 'Cannot modify other super admin accounts'}), 403
    
    # Validate password
    settings = SystemSettings.query.first()
    is_valid, pwd_error = validate_password(new_password, settings)
    
    if not is_valid:
        return jsonify({'error': f'Password validation failed: {pwd_error}'}), 400
    
    try:
        user.password_hash = hash_password(new_password)
        user.password_last_changed = datetime.utcnow()
        db.session.commit()
        
        log_audit_action(
            user_id=current_user.id,
            username=current_user.username,
            action='PASSWORD_RESET',
            target_type='user',
            target_id=user_id,
            details=f'Super admin reset password for user {user.username}',
            ip_address=get_client_ip()
        )
        
        return jsonify({'success': True, 'message': f'Password reset successfully for {user.username}'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@main_bp.route('/api/superadmin/settings', methods=['POST'])
@login_required
@super_admin_required
def api_update_settings():
    """Update system settings"""
    data = request.get_json()
    
    settings = SystemSettings.query.first()
    if not settings:
        settings = SystemSettings()
        db.session.add(settings)
    
    if 'signup_enabled' in data:
        settings.signup_enabled = data['signup_enabled']
    if 'maintenance_mode' in data:
        settings.maintenance_mode = data['maintenance_mode']
    if 'emergency_mode' in data:
        settings.emergency_mode = data['emergency_mode']
    if 'session_timeout' in data:
        settings.session_timeout = int(data['session_timeout'])
    if 'min_password_length' in data:
        settings.min_password_length = int(data['min_password_length'])
    if 'require_special_char' in data:
        settings.require_special_char = data['require_special_char']
    if 'require_uppercase' in data:
        settings.require_uppercase = data['require_uppercase']
    if 'require_number' in data:
        settings.require_number = data['require_number']
    # Email settings
    if 'email_enabled' in data:
        settings.email_enabled = data['email_enabled']
    if 'smtp_server' in data:
        settings.smtp_server = data['smtp_server']
    if 'smtp_port' in data:
        settings.smtp_port = int(data['smtp_port'])
    if 'smtp_username' in data:
        settings.smtp_username = data['smtp_username']
    if 'smtp_password' in data and data['smtp_password']:
        from app.security import encrypt_api_key
        settings.smtp_password = encrypt_api_key(data['smtp_password'])
    if 'smtp_from_email' in data:
        settings.smtp_from_email = data['smtp_from_email']
    if 'smtp_use_tls' in data:
        settings.smtp_use_tls = data['smtp_use_tls']
    
    db.session.commit()
    
    log_audit_action('SETTINGS_UPDATED', 'settings', None, json.dumps({k: v for k, v in data.items() if k != 'smtp_password'}))
    
    return jsonify({'success': True, 'message': 'Settings updated'})


@main_bp.route('/api/superadmin/test-email', methods=['POST'])
@login_required
@super_admin_required
def api_test_email():
    """Test email configuration"""
    import smtplib
    from email.mime.text import MIMEText
    from app.security import decrypt_api_key
    
    settings = SystemSettings.query.first()
    if not settings or not settings.email_enabled:
        return jsonify({'success': False, 'error': 'Email is not enabled'})
    
    if not settings.smtp_server or not settings.smtp_username:
        return jsonify({'success': False, 'error': 'SMTP settings incomplete'})
    
    try:
        # Decrypt SMTP password
        smtp_password = decrypt_api_key(settings.smtp_password) if settings.smtp_password else ''
        
        # Test connection
        if settings.smtp_use_tls:
            server = smtplib.SMTP(settings.smtp_server, settings.smtp_port, timeout=10)
            server.starttls()
        else:
            server = smtplib.SMTP_SSL(settings.smtp_server, settings.smtp_port, timeout=10)
        
        server.login(settings.smtp_username, smtp_password)
        server.quit()
        
        return jsonify({'success': True, 'message': 'Email connection successful'})
        
    except smtplib.SMTPAuthenticationError:
        return jsonify({'success': False, 'error': 'Authentication failed - check username/password'})
    except smtplib.SMTPConnectError:
        return jsonify({'success': False, 'error': 'Could not connect to SMTP server'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@main_bp.route('/api/superadmin/emergency-logout', methods=['POST'])
@login_required
@super_admin_required
def api_emergency_logout():
    """Force logout all users"""
    # In a real implementation, this would invalidate all sessions
    # For Flask-Login, we can update a session version or use a different approach
    
    settings = SystemSettings.query.first()
    if settings:
        settings.emergency_mode = True
        db.session.commit()
    
    log_audit_action('EMERGENCY_LOGOUT', 'system', None, 'All users logged out')
    
    return jsonify({'success': True, 'message': 'Emergency mode activated - all users will be logged out'})


@main_bp.route('/api/superadmin/security-scan', methods=['POST'])
@login_required
@super_admin_required
def api_security_scan():
    """Run platform security scan"""
    from flask import current_app
    
    scanner = SecurityScanner(current_app.config)
    results = scanner.run_full_scan(current_app.config)
    
    # Save results
    scan_record = SecurityScanResult(
        scan_type='manual',
        overall_score=results['overall_score'],
        severity=results['severity'],
        issues_count=results['issues_count'],
        issues_data=json.dumps(results['issues']),
        recommendations=json.dumps(results.get('recommendations', []))
    )
    db.session.add(scan_record)
    db.session.commit()
    
    log_audit_action('SECURITY_SCAN', 'security', scan_record.id, f'Score: {results["overall_score"]}')
    
    return jsonify(results)


@main_bp.route('/api/superadmin/delete-user', methods=['POST'])
@login_required
@super_admin_required
def api_delete_user():
    """Delete a user"""
    data = request.get_json()
    user_id = data.get('user_id')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN':
        return jsonify({'error': 'Cannot delete super admin'}), 403
    
    username = user.username
    db.session.delete(user)
    db.session.commit()
    
    log_audit_action('USER_DELETED', 'user', user_id, f'Username: {username}')
    
    return jsonify({'success': True, 'message': f'User {username} deleted'})


# ============ MAIN_ADMIN ROUTES ============

@main_bp.route('/main-admin')
@login_required
def main_admin_panel():
    """MAIN_ADMIN panel for user approval and management"""
    if not current_user.is_main_admin():
        flash('Unauthorized access', 'error')
        return redirect(url_for('main.dashboard'))
    
    # Get pending users (unapproved)
    pending_users = User.query.filter_by(is_approved=False).all()
    
    # Get all non-SUPER_ADMIN users
    all_users = User.query.filter(
        User.role != 'SUPER_ADMIN'
    ).all()
    
    return render_template('main_admin_panel.html',
                         pending_users=pending_users,
                         all_users=all_users)


@main_bp.route('/api/mainadmin/approve-user', methods=['POST'])
@login_required
def api_mainadmin_approve_user():
    """MAIN_ADMIN approves a user"""
    if not current_user.is_main_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    data = request.get_json()
    user_id = data.get('user_id')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN':
        return jsonify({'error': 'Cannot approve SUPER_ADMIN'}), 403
    
    user.is_approved = True
    user.rejection_reason = None
    db.session.commit()
    
    log_audit_action('USER_APPROVED', 'user', user_id, f'Approved by MAIN_ADMIN')
    
    return jsonify({'success': True, 'message': f'User approved successfully'})


@main_bp.route('/api/mainadmin/reject-user', methods=['POST'])
@login_required
def api_mainadmin_reject_user():
    """MAIN_ADMIN rejects a user"""
    if not current_user.is_main_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    data = request.get_json()
    user_id = data.get('user_id')
    reason = data.get('reason', 'No reason provided')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role == 'SUPER_ADMIN':
        return jsonify({'error': 'Cannot reject SUPER_ADMIN'}), 403
    
    user.is_approved = False
    user.rejection_reason = reason[:500]
    db.session.commit()
    
    log_audit_action('USER_REJECTED', 'user', user_id, f'Rejected by MAIN_ADMIN')
    
    return jsonify({'success': True, 'message': f'User rejected successfully'})


@main_bp.route('/api/mainadmin/delete-user', methods=['POST'])
@login_required
def api_mainadmin_delete_user():
    """MAIN_ADMIN deletes a user"""
    if not current_user.is_main_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    data = request.get_json()
    user_id = data.get('user_id')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role in ['SUPER_ADMIN', 'MAIN_ADMIN']:
        return jsonify({'error': f'Cannot delete {user.role} users'}), 403
    
    db.session.delete(user)
    db.session.commit()
    
    log_audit_action('USER_DELETED', 'user', user_id, f'Deleted by MAIN_ADMIN')
    
    return jsonify({'success': True, 'message': f'User deleted successfully'})


@main_bp.route('/api/mainadmin/assign-role', methods=['POST'])
@login_required
def api_mainadmin_assign_role():
    """MAIN_ADMIN assigns role to users (USER or ADMIN only)"""
    if not current_user.is_main_admin():
        return jsonify({'error': 'Unauthorized'}), 403
    
    data = request.get_json()
    user_id = data.get('user_id')
    new_role = data.get('role')
    
    # MAIN_ADMIN can only assign USER or ADMIN roles
    if new_role not in ['USER', 'ADMIN']:
        return jsonify({'error': 'Invalid role. MAIN_ADMIN can only assign USER or ADMIN'}), 400
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if user.role in ['SUPER_ADMIN', 'MAIN_ADMIN']:
        return jsonify({'error': f'Cannot change {user.role} role'}), 403
    
    old_role = user.role
    user.role = new_role
    db.session.commit()
    
    log_audit_action('ROLE_CHANGED', 'user', user_id, f'Changed by MAIN_ADMIN')
    
    return jsonify({'success': True, 'message': f'Role assigned successfully'})


# ============================================================================
# Error Handlers
# ============================================================================

@main_bp.app_errorhandler(404)
def not_found_error(error):
    return render_template('auth.html', mode='error', error_code=404, error_message='Page not found'), 404


@main_bp.app_errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template('auth.html', mode='error', error_code=500, error_message='Internal server error'), 500


@main_bp.app_errorhandler(429)
def ratelimit_handler(e):
    return jsonify({'error': 'Rate limit exceeded. Please try again later.'}), 429
