#!/usr/bin/env python3
"""
ThreatNexa Premium SOC Dashboard - Auto-Installer & Runner
Run: python start.py
"""

import sys
import os
import subprocess
import shutil
import os
os.makedirs("database", exist_ok=True)
# Set working directory to script location
os.chdir(os.path.dirname(os.path.abspath(__file__)))

print("""
================================================================================
    ThreatNexa Premium SOC Dashboard
    Auto-Installer & Runner
================================================================================
""")

# Required packages
REQUIRED_PACKAGES = [
    'flask',
    'flask-sqlalchemy',
    'flask-login',
    'flask-wtf',
    'flask-limiter',
    'werkzeug',
    'bcrypt',
    'cryptography',
    'requests',
    'python-dotenv',
    'email-validator',
    'pip-audit',
]

def install_package(package):
    """Install a package using pip"""
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", package, "-q"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        return True
    except subprocess.CalledProcessError:
        return False

def check_and_install_packages():
    """Check and install missing packages"""
    print("[*] Checking dependencies...")
    
    package_map = {
        'flask': 'flask',
        'flask_sqlalchemy': 'flask-sqlalchemy',
        'flask_login': 'flask-login',
        'flask_wtf': 'flask-wtf',
        'flask_limiter': 'flask-limiter',
        'werkzeug': 'werkzeug',
        'bcrypt': 'bcrypt',
        'cryptography': 'cryptography',
        'requests': 'requests',
        'dotenv': 'python-dotenv',
        'email_validator': 'email-validator',
        'pip_audit': 'pip-audit',
    }
    
    missing = []
    for import_name, pip_name in package_map.items():
        try:
            __import__(import_name)
        except ImportError:
            missing.append(pip_name)
    
    if missing:
        print(f"[*] Installing {len(missing)} missing packages...")
        for pkg in missing:
            print(f"    Installing {pkg}...", end=" ")
            if install_package(pkg):
                print("OK")
            else:
                print("FAILED")
                print(f"[!] Failed to install {pkg}. Please install manually.")
                sys.exit(1)
        print("[+] All packages installed successfully!")
    else:
        print("[+] All dependencies satisfied!")

def create_directories():
    """Create required directories"""
    dirs = [
        'app',
        'app/services',
        'app/utils',
        'templates',
        'static/css',
        'static/js',
        'static/img',
        'database',
        'config',
        'logs',
    ]
    
    for d in dirs:
        os.makedirs(d, exist_ok=True)
    
    print("[+] Directory structure verified!")

def cleanup_cache():
    """Remove __pycache__ and .pyc files"""
    for root, dirs, files in os.walk('.'):
        # Remove __pycache__ directories
        if '__pycache__' in dirs:
            shutil.rmtree(os.path.join(root, '__pycache__'), ignore_errors=True)
        # Remove .pyc files
        for f in files:
            if f.endswith('.pyc'):
                os.remove(os.path.join(root, f))

def create_env_file():
    """Create environment config if not exists"""
    env_path = 'config/app_config.env'
    if not os.path.exists(env_path):
        import secrets
        content = f"""# ThreatNexa Configuration
SECRET_KEY={secrets.token_hex(32)}
ENCRYPTION_KEY={secrets.token_urlsafe(32)}
DEBUG=False
DATABASE_URL=sqlite:///database/threatnexa.db
SESSION_TIMEOUT=30
RATE_LIMIT_LOGIN=5/minute
RATE_LIMIT_SCAN=10/minute
SIGNUP_ENABLED=True
MAINTENANCE_MODE=False
"""
        with open(env_path, 'w') as f:
            f.write(content)
        print("[+] Configuration file created!")
    else:
        print("[+] Configuration file exists!")

def create_gitignore():
    """Create .gitignore file"""
    gitignore_content = """# Python
__pycache__/
*.py[cod]
*$py.class
*.so
.Python
env/
venv/
.venv/

# Database
*.db
*.sqlite3
database/

# Config & Secrets
config/
*.env
.env

# Logs
logs/
*.log

# IDE
.idea/
.vscode/
*.swp
*.swo

# OS
.DS_Store
Thumbs.db

# Temp files
*.tmp
*.temp
"""
    with open('.gitignore', 'w') as f:
        f.write(gitignore_content)

def initialize_database():
    """Initialize database and create tables"""
    print("[*] Initializing database...")
    
    from app import create_app, db
    from app.models import User, SystemSettings
    
    app = create_app()
    
    with app.app_context():
        db.create_all()
        
        # Check if super admin exists
        super_admin = User.query.filter_by(role='SUPER_ADMIN').first()
        if not super_admin:
            print("[*] Creating default SUPER_ADMIN account...")
            import bcrypt
            password_hash = bcrypt.hashpw('Admin@123'.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            
            super_admin = User(
                username='superadmin',
                email='superadmin@threatnexa.local',
                password_hash=password_hash,
                role='SUPER_ADMIN',
                is_approved=True,
                is_active=True
            )
            db.session.add(super_admin)
            
            # Create default system settings
            settings = SystemSettings.query.first()
            if not settings:
                settings = SystemSettings()
                db.session.add(settings)
            
            db.session.commit()
            print("[+] SUPER_ADMIN account created!")
            print("    Username: superadmin")
            print("    Password: Admin@123")
            print("    [!] Please change password after first login!")
        else:
            print("[+] SUPER_ADMIN account exists!")
    
    print("[+] Database initialized!")

def start_server():
    """Start the Flask server"""
    print("\n" + "="*60)
    print("    ThreatNexa is starting...")
    print("="*60)
    print("\n    Access the platform at:")
    print("\n    >>> http://localhost:8000 <<<")
    print("\n    Press Ctrl+C to stop the server")
    print("="*60 + "\n")
    
    from app import create_app
    app = create_app()
    
    # Run the server
    app.run(
        host='0.0.0.0',
        port=8000,
        debug=False,
        threaded=True
    )

def main():
    """Main entry point"""
    try:
        # Step 1: Check and install packages
        check_and_install_packages()
        
        # Step 2: Create directories
        create_directories()
        
        # Step 3: Cleanup cache
        cleanup_cache()
        
        # Step 4: Create gitignore
        create_gitignore()
        
        # Step 5: Create env file
        create_env_file()
        
        # Step 6: Initialize database
        initialize_database()
        
        # Step 7: Start server
        start_server()
        
    except KeyboardInterrupt:
        print("\n[*] Server stopped by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()
