# Security Implementation Checklist
## EdgeCase Equalizer - Developer Reference

This checklist tracks the implementation status of security fixes identified in the OWASP security assessment.

**Related Documents:**
- [SECURITY_OWASP_REPORT.md](SECURITY_OWASP_REPORT.md) - Complete security analysis
- [SECURITY_SUMMARY.md](SECURITY_SUMMARY.md) - Quick reference guide

---

## 🔴 CRITICAL Priority (Implement Immediately)

### [ ] 1. Fix Command Injection in Post-Backup Command
**Status:** ⚠️ NOT FIXED  
**Severity:** CRITICAL (CVSS 9.8)  
**CWE:** CWE-78 - OS Command Injection

**Affected Files:**
- [ ] `web/app.py:269-271`
- [ ] `web/cli.py:76-80`
- [ ] `web/cli.py:143-147`
- [ ] `web/blueprints/auth.py:196-202`
- [ ] `web/blueprints/backups.py:131-136`

**Implementation Options:**

#### Option A: Remove Feature (Recommended)
```python
# Remove all instances of:
post_cmd = db.get_setting('post_backup_command', '')
if post_cmd:
    subprocess.run(...)

# Remove UI controls in templates/backups.html
# Remove database setting 'post_backup_command'
```

#### Option B: Strict Allowlist
```python
# In core/config.py or new security.py module:
ALLOWED_BACKUP_COMMANDS = {
    'rsync': ['-av', '-z', '--delete'],  # Allowed flags
    'rclone': ['sync', 'copy'],
    'scp': ['-r', '-p']
}

def validate_backup_command(cmd_string):
    """Validate and sanitize backup command."""
    if not cmd_string:
        return None
    
    parts = shlex.split(cmd_string)
    if not parts:
        raise ValueError("Empty command")
    
    command = parts[0]
    if command not in ALLOWED_BACKUP_COMMANDS:
        raise ValueError(f"Command '{command}' not allowed. Allowed: {list(ALLOWED_BACKUP_COMMANDS.keys())}")
    
    # Validate arguments
    for arg in parts[1:]:
        if arg.startswith('-'):
            # Check if flag is allowed
            if arg not in ALLOWED_BACKUP_COMMANDS[command]:
                raise ValueError(f"Flag '{arg}' not allowed for {command}")
        else:
            # Validate paths don't contain dangerous characters
            if any(c in arg for c in [';', '|', '&', '`', '$', '(', ')']):
                raise ValueError(f"Invalid characters in argument: {arg}")
    
    return parts  # Return validated parts

# Replace all subprocess.run calls:
try:
    validated_cmd = validate_backup_command(post_cmd)
    if validated_cmd:
        subprocess.run(validated_cmd, timeout=300)
except ValueError as e:
    print(f"[Security] Invalid backup command: {e}")
```

**Testing:**
```python
# Add to tests/test_security.py
def test_command_injection_prevented():
    malicious_commands = [
        "bash -c 'rm -rf /'",
        "rsync src dest; rm -rf /",
        "rsync src `rm -rf /` dest",
        "rsync src dest && curl http://attacker.com"
    ]
    
    for cmd in malicious_commands:
        with pytest.raises(ValueError):
            validate_backup_command(cmd)
```

---

### [ ] 2. Fix AppleScript Injection in Email
**Status:** ⚠️ NOT FIXED  
**Severity:** HIGH (CVSS 8.8)  
**CWE:** CWE-94 - Code Injection

**Affected Files:**
- [ ] `web/blueprints/statements.py:907-938`

**Implementation:**
```python
def escape_applescript_string(s):
    """
    Escape string for safe use in AppleScript.
    
    AppleScript uses backslash and double-quote as special characters.
    We must escape both to prevent injection.
    """
    if not s:
        return ""
    
    # Escape backslashes first (must be first!)
    s = s.replace('\\', '\\\\')
    # Then escape double quotes
    s = s.replace('"', '\\"')
    # Escape other potentially dangerous characters
    s = s.replace('$', '\\$')
    
    return s

# In compose_email_with_attachment():
subject = escape_applescript_string(subject)
recipient = escape_applescript_string(recipient)
pdf_path_escaped = escape_applescript_string(pdf_path) if pdf_path else ""

applescript = f'''
tell application "Mail"
    set newMessage to make new outgoing message with properties {{subject:"{subject}"}}
    tell newMessage
        make new to recipient at end of to recipients with properties {{address:"{recipient}"}}
        {f'make new attachment with properties {{{{file name:POSIX file "{pdf_path_escaped}"}}}} at after last paragraph' if pdf_path else ""}
    end tell
    activate
end tell
'''
```

**Testing:**
```python
def test_applescript_injection_prevented():
    dangerous_inputs = [
        'test@example.com"}} do shell script "malicious" tell application "Mail',
        'test"; rm -rf /; "',
        'test\\"; do shell script \\"malicious\\"; \\"'
    ]
    
    for email in dangerous_inputs:
        escaped = escape_applescript_string(email)
        assert '"' not in escaped.replace('\\"', '')  # No unescaped quotes
        assert '\\' not in escaped.replace('\\\\', '')  # No unescaped backslashes
```

---

### [ ] 3. Fix AppleScript Injection in Calendar
**Status:** ⚠️ NOT FIXED  
**Severity:** HIGH (CVSS 8.8)  
**CWE:** CWE-94 - Code Injection

**Affected Files:**
- [ ] `web/blueprints/scheduler.py:189-249`

**Implementation:**
```python
# Use same escape_applescript_string() function from above

# In add_to_apple_calendar():
title = escape_applescript_string(title)
location = escape_applescript_string(location)
calendar_name = escape_applescript_string(calendar_name)
notes = escape_applescript_string(notes)

script = f'''
tell application "Calendar"
    tell calendar "{calendar_name}"
        set newEvent to make new event with properties {{summary:"{title}", start date:theStartDate, end date:theEndDate, location:"{location}"}}
        tell newEvent
            set description to "{notes}"
        end tell
    end tell
end tell
'''
```

---

## 🔴 HIGH Priority (Fix Within 30 Days)

### [ ] 4. Add Security Headers
**Status:** ⚠️ NOT FIXED  
**Severity:** HIGH (CVSS 7.5)  
**CWE:** CWE-16 - Configuration

**Affected Files:**
- [ ] `web/app.py` - Add after_request handler

**Implementation:**
```python
# In web/app.py, after app creation:

@app.after_request
def set_security_headers(response):
    """Set security headers on all responses."""
    
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'DENY'
    
    # Prevent MIME type sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    
    # Enable XSS filter (legacy browsers)
    response.headers['X-XSS-Protection'] = '1; mode=block'
    
    # Control referrer information
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    
    # Restrict browser features
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    
    # Content Security Policy
    # Note: unsafe-inline needed for current inline scripts/styles
    # TODO: Move inline scripts to external files to tighten CSP
    csp_directives = [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline'",  # TODO: Remove unsafe-inline
        "style-src 'self' 'unsafe-inline'",   # TODO: Remove unsafe-inline
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'"
    ]
    response.headers['Content-Security-Policy'] = '; '.join(csp_directives)
    
    # HTTPS Strict Transport Security (if using HTTPS)
    # Uncomment if deploying with HTTPS:
    # response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    
    return response
```

**Testing:**
```bash
# Test headers are present
curl -I http://localhost:8080/ | grep -E "X-Frame-Options|X-Content-Type-Options|Content-Security-Policy"
```

---

### [ ] 5. Change Default Bind Address to Localhost
**Status:** ⚠️ NOT FIXED  
**Severity:** MEDIUM (CVSS 6.5)  
**CWE:** CWE-284 - Improper Access Control

**Affected Files:**
- [ ] `web/cli.py:234`

**Implementation:**
```python
# In web/cli.py, run() function:

def run():
    # ... existing code ...
    
    # Default to localhost only
    default_host = '127.0.0.1'
    host = os.environ.get('EDGECASE_HOST', default_host)
    
    # Warn if binding to non-localhost
    if host not in ('127.0.0.1', 'localhost'):
        print("\n" + "="*70)
        print("⚠️  WARNING: Server will be accessible from your network!")
        print("="*70)
        print(f"Binding to: {host}")
        print("Ensure firewall is properly configured.")
        print("For local-only access, use: EDGECASE_HOST=127.0.0.1")
        print("="*70 + "\n")
        
        # Optional: Require confirmation for non-localhost
        if '--yes' not in sys.argv:
            response = input("Continue? (yes/no): ")
            if response.lower() != 'yes':
                print("Aborted.")
                sys.exit(0)
    
    # ... rest of function ...
    
    if '--dev' in sys.argv:
        app.run(host=host, port=port, debug=True)
    else:
        serve(app, host=host, port=port)
```

**Documentation Update:**
```python
# In show_help():
help_text = """
...
Environment variables:
  EDGECASE_PORT  Port number (default: 8080)
  EDGECASE_HOST  Bind address (default: 127.0.0.1, use 0.0.0.0 for network access)
  EDGECASE_DATA  Custom data directory
...
"""
```

---

### [ ] 6. Upgrade Cryptography Library
**Status:** ⚠️ NOT FIXED  
**Severity:** MEDIUM

**Action Items:**
- [ ] Update `requirements.txt`: Change `cryptography==46.0.3` to `cryptography>=46.0.3`
- [ ] Update `pyproject.toml`: Ensure version is `>=46.0.0`
- [ ] Run: `pip install --upgrade 'cryptography>=46.0.3'`
- [ ] Test application still works after upgrade
- [ ] Check for deprecation warnings

---

## 🟡 MEDIUM Priority (Fix Within 90 Days)

### [ ] 7. Implement Comprehensive Security Logging
**Status:** ⚠️ NOT FIXED  
**Files to Create:**
- [ ] `core/security_logger.py` - Centralized security logging

**Implementation:**
```python
# core/security_logger.py
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from functools import wraps
from flask import request, session
import time

def setup_security_logger(data_dir):
    """Setup security event logger."""
    logger = logging.getLogger('security')
    logger.setLevel(logging.INFO)
    
    # File handler with rotation
    handler = RotatingFileHandler(
        Path(data_dir) / 'security.log',
        maxBytes=10*1024*1024,  # 10MB
        backupCount=5
    )
    
    formatter = logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    return logger

class SecurityLogger:
    """Centralized security event logging."""
    
    def __init__(self, logger):
        self.logger = logger
    
    def _get_context(self):
        """Get request context for logging."""
        try:
            ip = request.headers.get('X-Forwarded-For', request.remote_addr)
            user_agent = request.headers.get('User-Agent', 'Unknown')
            return f"IP={ip} UA={user_agent[:50]}"
        except:
            return "IP=Unknown"
    
    def log_login_success(self):
        """Log successful login."""
        self.logger.info(f"LOGIN_SUCCESS {self._get_context()}")
    
    def log_login_failure(self, reason="invalid_password"):
        """Log failed login attempt."""
        self.logger.warning(f"LOGIN_FAILURE {self._get_context()} reason={reason}")
    
    def log_logout(self):
        """Log logout."""
        self.logger.info(f"LOGOUT {self._get_context()}")
    
    def log_password_change(self):
        """Log password change."""
        self.logger.info(f"PASSWORD_CHANGE {self._get_context()}")
    
    def log_rate_limit_exceeded(self):
        """Log rate limit violation."""
        self.logger.warning(f"RATE_LIMIT_EXCEEDED {self._get_context()}")
    
    def log_session_timeout(self):
        """Log session timeout."""
        self.logger.info(f"SESSION_TIMEOUT {self._get_context()}")
    
    def log_backup_created(self, filename):
        """Log backup creation."""
        self.logger.info(f"BACKUP_CREATED file={filename}")
    
    def log_restore_initiated(self, filename):
        """Log restore operation."""
        self.logger.info(f"RESTORE_INITIATED {self._get_context()} file={filename}")
    
    def log_data_export(self, export_type):
        """Log data export."""
        self.logger.info(f"DATA_EXPORT {self._get_context()} type={export_type}")
    
    def log_file_upload(self, filename, client_id):
        """Log file upload."""
        self.logger.info(f"FILE_UPLOAD {self._get_context()} file={filename} client={client_id}")
    
    def log_security_error(self, error_type, details=""):
        """Log security error."""
        self.logger.error(f"SECURITY_ERROR {self._get_context()} type={error_type} details={details}")
```

**Integration Points:**
- [ ] `web/blueprints/auth.py` - Login/logout events
- [ ] `web/app.py` - Session timeout events
- [ ] `utils/backup.py` - Backup/restore events
- [ ] `web/utils.py` - File upload events

---

### [ ] 8. Add File Upload Validation
**Status:** ⚠️ NOT FIXED  
**Files to Modify:**
- [ ] `web/utils.py:186-257`

**Implementation:**
```python
# In web/utils.py or new web/file_validator.py

import magic  # python-magic library

# Allowed file extensions and their expected MIME types
ALLOWED_FILE_TYPES = {
    # Documents
    'pdf': ['application/pdf'],
    'doc': ['application/msword'],
    'docx': ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
    'xls': ['application/vnd.ms-excel'],
    'xlsx': ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
    'txt': ['text/plain'],
    'csv': ['text/csv', 'text/plain'],
    
    # Images
    'jpg': ['image/jpeg'],
    'jpeg': ['image/jpeg'],
    'png': ['image/png'],
    'gif': ['image/gif'],
}

def validate_file_upload(file, max_size_mb=50):
    """
    Validate uploaded file for security.
    
    Args:
        file: FileStorage object
        max_size_mb: Maximum file size in MB
        
    Returns:
        tuple: (is_valid, error_message)
    """
    # Check filename exists
    if not file or not file.filename:
        return False, "No file provided"
    
    # Get extension
    if '.' not in file.filename:
        return False, "File has no extension"
    
    ext = file.filename.rsplit('.', 1)[1].lower()
    
    # Check extension is allowed
    if ext not in ALLOWED_FILE_TYPES:
        return False, f"File type .{ext} not allowed. Allowed types: {', '.join(ALLOWED_FILE_TYPES.keys())}"
    
    # Read file header for MIME type detection
    file_header = file.read(2048)
    file.seek(0)  # Reset to beginning
    
    # Detect MIME type
    mime_type = magic.from_buffer(file_header, mime=True)
    
    # Verify MIME type matches extension
    allowed_mimes = ALLOWED_FILE_TYPES[ext]
    if mime_type not in allowed_mimes:
        return False, f"File content type {mime_type} doesn't match extension .{ext}"
    
    # Check file size
    file.seek(0, 2)  # Seek to end
    size_bytes = file.tell()
    file.seek(0)  # Reset to beginning
    
    max_bytes = max_size_mb * 1024 * 1024
    if size_bytes > max_bytes:
        return False, f"File too large ({size_bytes / 1024 / 1024:.1f}MB). Maximum: {max_size_mb}MB"
    
    return True, None

# Modify save_uploaded_files() function:
def save_uploaded_files(files, descriptions, entry_id, db, client_id=None):
    """Save uploaded files with validation."""
    if not files or not files[0].filename:
        return []
    
    saved_files = []
    errors = []
    
    for i, file in enumerate(files):
        if file and file.filename:
            # Validate file
            is_valid, error = validate_file_upload(file)
            if not is_valid:
                errors.append(f"{file.filename}: {error}")
                continue
            
            # ... rest of existing save logic ...
    
    if errors:
        raise ValueError(f"File validation failed: {'; '.join(errors)}")
    
    return saved_files
```

**Dependencies:**
```bash
pip install python-magic
# On macOS: brew install libmagic
# On Linux: apt-get install libmagic1
```

---

### [ ] 9. Invalidate Sessions on Password Change
**Status:** ⚠️ NOT FIXED  
**Files:**
- [ ] `web/blueprints/auth.py:232-515`

**Implementation:**
```python
# At the end of change_password_progress() SSE endpoint:

# After password change succeeds:
yield f"data: {json.dumps({'status': 'complete', 'message': 'Password changed successfully!'})}\n\n"

# Clear current session (user must re-login)
session.clear()
current_app.config['db'] = None

# Note: SSE connection will be closed, triggering client-side redirect to login
```

```javascript
// In web/templates/change_password.html JavaScript:

eventSource.addEventListener('message', function(e) {
    const data = JSON.parse(e.data);
    
    if (data.status === 'complete') {
        // Show success message
        statusDiv.innerHTML = '<p class="success">' + data.message + '</p>';
        statusDiv.innerHTML += '<p>Please log in with your new password.</p>';
        
        eventSource.close();
        
        // Redirect to login after 2 seconds
        setTimeout(() => {
            window.location.href = '/login?message=password_changed';
        }, 2000);
    }
    // ... handle other statuses ...
});
```

---

### [ ] 10. Make Rate Limiting Persistent
**Status:** ⚠️ NOT FIXED  
**Files:**
- [ ] `web/blueprints/auth.py:16-82`

**Implementation:**
```python
# Replace in-memory _login_attempts dictionary with database storage

# In core/database.py, add new table:
def _initialize_schema(self):
    # ... existing tables ...
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rate_limiting (
            ip_address TEXT PRIMARY KEY,
            attempt_count INTEGER DEFAULT 0,
            lockout_until INTEGER DEFAULT 0,
            first_attempt INTEGER NOT NULL,
            last_attempt INTEGER NOT NULL
        )
    """)

# In auth.py, replace functions:

def _check_rate_limit():
    """Check if client IP is rate-limited (database-backed)."""
    from core.config import DATA_DIR
    from core.database import Database
    
    ip = _get_client_ip()
    now = time.time()
    
    # Get current app database connection
    db = current_app.config.get('db')
    if not db:
        # No database yet (pre-login), use in-memory (temporary)
        return _check_rate_limit_memory()
    
    conn = db.connect()
    cursor = conn.cursor()
    
    cursor.execute(
        "SELECT attempt_count, lockout_until FROM rate_limiting WHERE ip_address = ?",
        (ip,)
    )
    result = cursor.fetchone()
    
    if result:
        attempt_count, lockout_until = result
        
        # Check if currently locked out
        if lockout_until > now:
            remaining = int(lockout_until - now)
            return True, remaining
        
        # Clear old lockout if expired
        if lockout_until > 0 and lockout_until <= now:
            cursor.execute(
                "UPDATE rate_limiting SET lockout_until = 0 WHERE ip_address = ?",
                (ip,)
            )
            conn.commit()
    
    return False, 0
```

---

### [ ] 11. Set Restrictive File Permissions
**Status:** ⚠️ NOT FIXED  
**Files:**
- [ ] `core/config.py` or `web/app.py`

**Implementation:**
```python
# In core/config.py or at app startup:

import os
import stat
from pathlib import Path

def set_secure_file_permissions():
    """Set restrictive permissions on sensitive files."""
    sensitive_files = [
        DATA_DIR / 'edgecase.db',
        DATA_DIR / '.salt',
        DATA_DIR / '.secret_key',
        DATA_DIR / 'security.log'  # If implemented
    ]
    
    for filepath in sensitive_files:
        if filepath.exists():
            try:
                # chmod 600 - owner read/write only
                os.chmod(filepath, stat.S_IRUSR | stat.S_IWUSR)
                print(f"[Security] Set permissions 600 on {filepath.name}")
            except (OSError, PermissionError) as e:
                print(f"[Security] Warning: Could not set permissions on {filepath.name}: {e}")
    
    # Set directory permissions (700 - owner only)
    sensitive_dirs = [
        DATA_DIR,
        ATTACHMENTS_DIR,
        ASSETS_DIR,
        BACKUPS_DIR
    ]
    
    for dirpath in sensitive_dirs:
        if dirpath.exists():
            try:
                # chmod 700 - owner rwx only
                os.chmod(dirpath, stat.S_IRWXU)
                print(f"[Security] Set permissions 700 on {dirpath.name}/")
            except (OSError, PermissionError) as e:
                print(f"[Security] Warning: Could not set permissions on {dirpath.name}/: {e}")

# Call at startup:
# In web/app.py, after DATA_DIR.mkdir():
set_secure_file_permissions()
```

---

## Testing Checklist

### Security Test Suite
- [ ] Create `tests/test_security.py`
- [ ] Test command injection prevention
- [ ] Test AppleScript injection prevention  
- [ ] Test security headers presence
- [ ] Test rate limiting (persistent)
- [ ] Test file upload validation
- [ ] Test session invalidation on password change
- [ ] Test file permissions are set correctly

### Manual Testing
- [ ] Verify localhost-only binding
- [ ] Test security logging captures events
- [ ] Verify old sessions invalid after password change
- [ ] Test malicious file upload rejected
- [ ] Test rate limiting survives restart

---

## Documentation Updates

- [ ] Update README.md with security recommendations
- [ ] Document security features in docs/
- [ ] Add SECURITY.md with responsible disclosure policy
- [ ] Document HIPAA compliance considerations
- [ ] Add security testing to CI/CD documentation

---

## Progress Tracking

**Started:** 2026-02-03  
**Target Completion:** TBD  
**Last Updated:** 2026-02-03

**Critical Fixes:** 0/3 complete (0%)  
**High Priority:** 0/3 complete (0%)  
**Medium Priority:** 0/5 complete (0%)

---

**Note:** This checklist should be updated as fixes are implemented. Each checkbox should be marked when the corresponding fix is completed, tested, and deployed.
