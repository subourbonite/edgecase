# Security Vulnerability Analysis Report

## EdgeCase Equalizer - Comprehensive Security Assessment

**Analysis Date:** 2026-02-03
**Methodology:** OWASP Top 10, Dependency Security Bulletins, Static Code Analysis, Cryptographic Review, STRIDE Threat Modeling, Attack Surface Mapping, Defense-in-Depth Evaluation, Deployment Configuration Hardening

**Application Context:** Single-user desktop healthcare application for psychotherapists containing Protected Health Information (PHI) including mental health records, client PII, and financial data.

---

## Executive Summary

This comprehensive security analysis of the EdgeCase Equalizer application identified **42 vulnerabilities** across multiple categories. The application handles highly sensitive mental health records subject to HIPAA regulations and requires enhanced security controls beyond typical web applications.

### Risk Summary

| Severity | Count | Key Issues |
|----------|-------|------------|
| **Critical** | 6 | Network binding to all interfaces, Zip Slip, arbitrary file read, command injection, AI dependency CVEs |
| **High** | 10 | Debug mode exposure, no TLS, AppleScript injection, CSRF bypass, no auth logging, cloud backup risks |
| **Medium** | 14 | Various auth, session, file permission, and configuration issues |
| **Low** | 12 | Minor security improvements recommended |

### HIPAA Compliance Status

| Requirement | Status | Gap |
|------------|--------|-----|
| Access Control (164.312(a)) | Partial | No MFA, weak rate limiting, network exposure |
| Audit Controls (164.312(b)) | **Failed** | No login logging, incomplete access audit |
| Integrity Controls (164.312(c)) | Good | Edit history, entry locking |
| Transmission Security (164.312(e)) | **Failed** | HTTP only, no TLS, bound to 0.0.0.0 |
| Encryption (164.312(a)(2)(iv)) | Good | AES-256 database, Fernet files |

---

## Table of Contents

1. [Critical Vulnerabilities](#1-critical-vulnerabilities)
2. [High Severity Vulnerabilities](#2-high-severity-vulnerabilities)
3. [Medium Severity Vulnerabilities](#3-medium-severity-vulnerabilities)
4. [Low Severity Vulnerabilities](#4-low-severity-vulnerabilities)
5. [Deployment Configuration Issues](#5-deployment-configuration-issues)
6. [Attack Surface Analysis](#6-attack-surface-analysis)
7. [STRIDE Threat Model](#7-stride-threat-model)
8. [Defense-in-Depth Analysis](#8-defense-in-depth-analysis)
9. [Dependency Security Analysis](#9-dependency-security-analysis)
10. [Positive Security Findings](#10-positive-security-findings)
11. [Remediation Priority Matrix](#11-remediation-priority-matrix)

---

## 1. Critical Vulnerabilities

### 1.1 Network Binding to All Interfaces (0.0.0.0)
**CVSS Estimate:** 9.1 (Critical)
**File:** `web/cli.py:228, 234`

**Description:** The application binds to `0.0.0.0` in BOTH development and production modes, exposing the entire application to anyone on the local network:

```python
# Development mode (line 228)
app.run(host='0.0.0.0', port=port, debug=True)

# Production mode with Waitress (line 234)
serve(app, host='0.0.0.0', port=port)
```

**Impact:**
- Any device on the local network (coffee shop WiFi, home network, coworking space) can access the application
- Combined with HTTP-only transport, all PHI is transmitted in plaintext over the network
- Session cookies can be intercepted by anyone on the same network
- Brute force attacks against the login are possible from any network device

**HIPAA Impact:** Direct exposure of PHI to unauthorized network users; mandatory breach notification trigger.

**Remediation:**
```python
# For single-user desktop app, bind to localhost ONLY
serve(app, host='127.0.0.1', port=port)
```

---

### 1.2 Zip Slip Vulnerability in Backup Restore
**CVSS Estimate:** 9.8 (Critical)
**File:** `utils/backup.py:554-564`

**Description:** The backup restore function uses `zf.extract()` without validating that extracted file paths remain within the intended directory:

```python
for name in zf.namelist():
    if name != '_backup_metadata.json':
        zf.extract(name, RESTORE_STAGING_DIR)  # VULNERABLE
```

**Impact:** A malicious backup archive with entries like `../../../etc/cron.d/backdoor` could write files anywhere on the filesystem, enabling remote code execution.

**Remediation:**
```python
for member in zf.namelist():
    target_path = os.path.join(RESTORE_STAGING_DIR, member)
    abs_target = os.path.abspath(target_path)
    abs_staging = os.path.abspath(RESTORE_STAGING_DIR)

    if not abs_target.startswith(abs_staging + os.sep):
        raise ValueError(f"Path traversal detected: {member}")

    zf.extract(member, RESTORE_STAGING_DIR)
```

---

### 1.3 Arbitrary File Read via Attachment Path
**CVSS Estimate:** 8.6 (Critical)
**File:** `web/blueprints/entries.py:43-47`

**Description:** The `resolve_attachment_path()` function accepts absolute paths without validation:

```python
def resolve_attachment_path(filepath):
    if os.path.isabs(filepath):
        return filepath  # DANGEROUS: Returns ANY absolute path
    return str(DATA_ROOT / filepath)
```

**Impact:** If database records can be manipulated, attackers can read any file on the system.

---

### 1.4 Post-Backup Arbitrary Command Execution
**CVSS Estimate:** 8.5 (Critical)
**Files:** `web/blueprints/backups.py:131-138`, `web/app.py:266-273`, `web/cli.py:74-80`, `web/blueprints/auth.py:197-203`

**Description:** The `post_backup_command` setting allows arbitrary shell command execution:

```python
post_cmd = db.get_setting('post_backup_command', '')
if post_cmd:
    subprocess.run(shlex.split(post_cmd), timeout=300)
```

**Impact:** While stored in the encrypted database, if an attacker gains temporary access to the application, they can configure a malicious command that executes automatically on every logout, session timeout, or shutdown.

**Attack Vector:**
1. Gain brief access to unlocked application
2. Set `post_backup_command` to reverse shell or data exfiltration payload
3. Command executes automatically at next logout

---

### 1.5 llama-cpp-python CVE-2026-21869 (Unpatched)
**CVSS Score:** 8.8 (High - No Patch Available)
**File:** `ai/assistant.py`

**Description:** The `n_discard` parameter is parsed from JSON without validation. Negative values cause out-of-bounds memory writes.

**Status:** No patch available as of 2026-02-03.

---

### 1.6 Hugging Face Model Supply Chain Risk
**CVSS Estimate:** 8.0 (Critical Architectural Risk)
**File:** `ai/assistant.py:196-201`

**Description:** AI models downloaded without hash verification. The application downloads ~5GB model files from Hugging Face with no integrity checks.

**Mitigating Factor:** Uses `.gguf` format (not pickle), significantly reducing risk.

---

## 2. High Severity Vulnerabilities

### 2.1 Debug Mode Exposes Interactive Debugger
**CVSS Estimate:** 8.0
**File:** `web/cli.py:228`

**Description:** Development mode enables Flask's Werkzeug debugger with `debug=True` while bound to all interfaces:

```python
app.run(host='0.0.0.0', port=port, debug=True)
```

**Impact:** Anyone on the network can potentially execute arbitrary Python code via the debugger, view all patient data in memory, and access encryption keys.

---

### 2.2 No TLS/HTTPS Support
**CVSS Estimate:** 7.5
**Files:** `web/cli.py`, `web/app.py:103`

**Description:** All traffic is unencrypted HTTP. Combined with network exposure (1.1), this means:
- Session cookies transmitted in plaintext
- All PHI visible to network sniffers
- MITM attacks trivially possible

```python
app.config['SESSION_COOKIE_SECURE'] = False  # Cannot be True without HTTPS
```

---

### 2.3 AppleScript Command Injection (Calendar)
**CVSS Estimate:** 7.5
**File:** `web/blueprints/scheduler.py:217-246`

**Description:** User-controlled data (`file_number`, `calendar_name`, `meet_link`, `notes`) interpolated into AppleScript without complete escaping.

---

### 2.4 AppleScript Command Injection (Email)
**CVSS Estimate:** 7.5
**File:** `web/blueprints/statements.py:864-956`

**Description:** Email recipient, PDF path, and `email_from` fields interpolated into AppleScript.

---

### 2.5 CSRF Bypass for JSON/Multipart Requests
**CVSS Estimate:** 7.0
**File:** `web/app.py:84-97`

**Description:** CSRF protection completely bypassed for JSON and file upload requests:

```python
if 'application/json' in content_type:
    return  # Skip CSRF
if 'multipart/form-data' in content_type:
    return  # Skip CSRF
```

---

### 2.6 No Authentication Event Logging
**CVSS Estimate:** 6.5 (HIPAA Compliance)
**File:** Authentication system generally

**Description:** Failed and successful login attempts are not logged. This prevents detection of brute force attacks and creates audit trail gaps.

**HIPAA Impact:** Violates 45 CFR 164.312(b) audit control requirements.

---

### 2.7 Cloud Backup Security Risks
**CVSS Estimate:** 6.5
**File:** `utils/backup.py:1013-1064`

**Description:** Application encourages backing up to cloud folders (iCloud, Dropbox, Google Drive, OneDrive). Backup files contain:
- Encrypted database (same password as main)
- Salt file (plaintext)
- Secret key file (plaintext)

**HIPAA Impact:** Cloud storage may not meet BAA requirements without additional controls.

---

### 2.8 Logo/Signature Path Traversal
**CVSS Estimate:** 7.5
**File:** `web/blueprints/settings.py:238-268`

---

### 2.9 Timing Attack in Password Verification
**CVSS Estimate:** 6.5
**File:** `core/database.py:61-63`

```python
def verify_password(self, password):
    return password == self.password  # Timing vulnerable - use hmac.compare_digest
```

---

### 2.10 sqlcipher3 Unmaintained Dependency
**CVSS Estimate:** 6.0
**File:** `requirements.txt`

**Description:** Package has explicit "use at your own risk" warning and no security policy.

---

## 3. Medium Severity Vulnerabilities

### 3.1 Missing Entry Ownership Verification
**File:** `web/blueprints/entries.py:596-903`

Entry edit routes don't verify the entry belongs to the client_id in the URL.

---

### 3.2 Attachment Access Without Authorization
**File:** `web/blueprints/entries.py:1734-1849`

Only checks if attachment exists, not if user should have access.

---

### 3.3 Weak Password Complexity Requirements
**File:** `web/blueprints/auth.py:122-125`

Only enforces 8-character minimum.

---

### 3.4 SESSION_COOKIE_SECURE=False
**File:** `web/app.py:103`

---

### 3.5 In-Memory Rate Limiting (Resets on Restart)
**File:** `web/blueprints/auth.py:19`

---

### 3.6 X-Forwarded-For Header Trusted Unconditionally
**File:** `web/blueprints/auth.py:27-28`

Attackers can bypass rate limiting by spoofing this header.

---

### 3.7 Missing Cache-Control Headers
**File:** `web/blueprints/auth.py:218-230`

---

### 3.8 Arbitrary Directory Listing
**File:** `web/blueprints/backups.py:222-293`

The `/api/backup/list-folders` endpoint can enumerate any directory.

---

### 3.9 Limited Security Logging
**File:** Throughout codebase

Uses `print()` for logging. No structured logging or audit trail.

---

### 3.10 Insecure Temporary File Handling
**File:** `web/blueprints/statements.py:530, 773, 821`

PDFs with patient billing info written to system temp directory (`/tmp`) with default permissions.

---

### 3.11 Password Stored in Memory
**File:** `core/database.py:30`

```python
self.password = password  # Plaintext in memory for session duration
```

---

### 3.12 No Multi-Factor Authentication
**File:** Authentication system

Single-factor authentication for highly sensitive mental health records.

---

### 3.13 No Session Invalidation on Password Change
**File:** `web/blueprints/auth.py`

Existing sessions remain valid after password change.

---

### 3.14 Edit History Bypassed for Draft Saves
**File:** `web/blueprints/entries.py:682-684`

Draft saves bypass audit trail.

---

## 4. Low Severity Vulnerabilities

### 4.1 Secret Key File Permissions
**File:** `web/app.py:35-36`

Created with default umask, potentially world-readable.

---

### 4.2 Salt File Permissions
**File:** `core/encryption.py:22-31`

Same issue as secret key.

---

### 4.3 Logout via GET Request
**File:** `web/blueprints/auth.py:218`

---

### 4.4 Per-Installation Salt Reuse
**File:** `core/encryption.py:16-33`

---

### 4.5 No SQLCipher KDF Configuration
**File:** `core/database.py:40-48`

---

### 4.6 Extension-Only File Validation
**File:** `web/blueprints/settings.py`

---

### 4.7 Thunderbird Command Injection
**File:** `web/blueprints/statements.py:960-1009`

---

### 4.8 No Model Integrity Verification
**File:** `ai/assistant.py:183-206`

---

### 4.9 Predictable Default Port
**File:** `web/cli.py:185-201`

Port 8080 is well-known and easily targeted by scanners.

---

### 4.10 Environment Variable for Secret Key
**File:** `web/app.py:25`

`EDGECASE_SECRET_KEY` env var can be logged by process managers.

---

### 4.11 No Screen Lock Integration
**File:** Session management

No integration with OS screen lock for automatic logout.

---

### 4.12 Session Timeout Backup Blocks UI
**File:** `web/app.py:248-280`

Synchronous backup on timeout can block user access.

---

## 5. Deployment Configuration Issues

### 5.1 Network Binding Summary

| Mode | Host | Risk Level |
|------|------|------------|
| Development | 0.0.0.0 | **CRITICAL** |
| Production | 0.0.0.0 | **CRITICAL** |
| Recommended | 127.0.0.1 | Safe |

### 5.2 File Permission Requirements

| File | Contains | Current | Required |
|------|----------|---------|----------|
| `data/.secret_key` | Session signing key | Default umask | 0600 |
| `data/.salt` | Encryption salt | Default umask | 0600 |
| `data/edgecase.db` | Encrypted PHI | Default umask | 0600 |
| `backups/*.zip` | Full backups | Default umask | 0600 |

### 5.3 Recommended Deployment Hardening

```python
# web/cli.py - REQUIRED CHANGES
serve(app, host='127.0.0.1', port=port)  # Localhost only

# NEVER run with --dev flag in production
if '--dev' in sys.argv:
    print("WARNING: Debug mode should NEVER be used with patient data")
    app.run(host='127.0.0.1', port=port, debug=True)  # Still localhost
```

---

## 6. Attack Surface Analysis

### 6.1 Network Attack Surface

| Component | Exposure | Risk |
|-----------|----------|------|
| Web Server (0.0.0.0:8080) | All network interfaces | **CRITICAL** |
| Protocol | HTTP (unencrypted) | **HIGH** |
| Session Cookies | Transmitted plaintext | **HIGH** |

### 6.2 Unauthenticated Endpoints

| Endpoint | Method | Data Exposed |
|----------|--------|--------------|
| `/login` | GET, POST | Login form |
| `/api/heartbeat` | GET | Server status |
| `/api/session-status` | GET | Timeout config |
| `/static/*` | GET | Assets |

### 6.3 Process Attack Surface

| Subprocess | User Input | Risk |
|------------|------------|------|
| `osascript` (Calendar) | Event details | **HIGH** - Injection |
| `osascript` (Email) | Email content | **HIGH** - Injection |
| `thunderbird` | Email content | Medium |
| Shell (post_backup_command) | Full command | **CRITICAL** |

### 6.4 File System Attack Surface

| Location | Content | Protection |
|----------|---------|------------|
| `data/edgecase.db` | All PHI | SQLCipher AES-256 |
| `data/.secret_key` | Session key | **None** |
| `data/.salt` | Encryption salt | **None** |
| `backups/*.zip` | Full data | **Unencrypted ZIP** |
| `/tmp/*.pdf` | Billing info | **None** |

---

## 7. STRIDE Threat Model

### Spoofing
- **S-1:** Network exposure allows unauthorized access attempts
- **S-2:** Rate limiting bypassable via X-Forwarded-For
- **S-3:** Session cookies not secure (HTTP)
- **S-4:** No multi-factor authentication

### Tampering
- **T-1:** Post-backup command injection
- **T-2:** AppleScript injection (calendar)
- **T-3:** AppleScript injection (email)
- **T-4:** Path traversal in attachments
- **T-5:** Zip Slip in backup restore

### Repudiation
- **R-1:** No authentication logging
- **R-2:** Draft saves bypass edit history
- **R-3:** No database access logging

### Information Disclosure
- **I-1:** Network exposure exposes all PHI
- **I-2:** No TLS encryption in transit
- **I-3:** Password in memory
- **I-4:** Temp files with PHI
- **I-5:** Cloud backups may leak
- **I-6:** Secret key files world-readable

### Denial of Service
- **D-1:** Session timeout backup blocks UI
- **D-2:** Large file uploads could fill disk

### Elevation of Privilege
- **E-1:** CSRF bypass for JSON APIs
- **E-2:** No secondary authorization checks
- **E-3:** Single user model (by design)

---

## 8. Defense-in-Depth Analysis

### 8.1 If Authentication Is Bypassed

**Current State: FULL ACCESS to all data**

| Data | Protection After Auth Bypass |
|------|------------------------------|
| All client PII | None |
| Therapy session notes | None |
| Financial data | None |
| File attachments | None (decrypted on-demand) |

**Missing Layers:**
- Re-authentication for sensitive operations
- Session binding to client fingerprint
- Per-resource authorization

### 8.2 If Network Binding Exposes App

**Current State: CRITICAL exposure**

- Unauthenticated endpoints accessible
- Brute force attacks possible (rate limiting is weak)
- All traffic interceptable (no TLS)

### 8.3 If Database Password Is Leaked

**Current State: COMPLETE compromise**

- Database fully accessible
- ALL backups use same password
- Salt and secret key files are plaintext

**Missing Layers:**
- Separate backup encryption key
- Hardware-bound key (Keychain/libsecret)

### 8.4 If Dependency Is Compromised

**Current State: Full user-level access**

- No sandboxing
- No integrity verification
- Full file system access
- Password in memory

---

## 9. Dependency Security Analysis

### Dependencies at Safe Versions

| Package | Version | Status |
|---------|---------|--------|
| Flask | 3.1.2 | Safe |
| Werkzeug | 3.1.5 | Patched |
| Jinja2 | 3.1.6 | Patched |
| cryptography | 46.0.3 | Safe |
| ReportLab | 4.4.7 | Patched |
| pypdf | 6.6.2 | Patched |
| Pillow | 12.0.0 | Patched |
| Waitress | 3.0.2 | Patched |

### Dependencies Requiring Attention

| Package | Version | Issue | Severity |
|---------|---------|-------|----------|
| llama-cpp-python | 0.3.16 | CVE-2026-21869 (unpatched) | Critical |
| huggingface_hub | - | Supply chain risk | Critical |
| sqlcipher3 | 0.5.4 | Unmaintained | High |

---

## 10. Positive Security Findings

The application implements several security best practices:

- **Strong Password Hashing:** PBKDF2-HMAC-SHA256 with 480,000 iterations
- **Database Encryption:** SQLCipher (AES-256) for data at rest
- **File Encryption:** Fernet (AES-128-CBC with HMAC-SHA256)
- **Secure RNG:** Consistent use of `os.urandom()` and `uuid.uuid4()`
- **SQL Injection Prevention:** Parameterized queries with column whitelisting
- **XSS Prevention:** Jinja2 auto-escaping enabled, no `autoescape false`
- **Session Fixation Protection:** `session.clear()` called on login
- **Rate Limiting:** 5 failed login attempts triggers 5-minute lockout
- **Backup Integrity:** SHA-256 hashing and ZIP verification
- **Pre-Restore Backup:** Safety backup created before restore operations
- **Local AI Processing:** No PHI sent to external services

---

## 11. Remediation Priority Matrix

### Immediate (Critical - Fix Today)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 1 | **Change network binding to 127.0.0.1** | web/cli.py:228,234 | **Low** |
| 2 | **Disable debug mode on 0.0.0.0** | web/cli.py:228 | **Low** |
| 3 | Zip Slip vulnerability | utils/backup.py | Medium |
| 4 | Arbitrary file read via attachment path | entries.py | Medium |

### Short-Term (High - Within 1 week)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 5 | AppleScript command injection (calendar) | scheduler.py | Low |
| 6 | AppleScript command injection (email) | statements.py | Low |
| 7 | Set file permissions to 0600 | app.py, encryption.py | Low |
| 8 | Add authentication event logging | auth.py | Medium |
| 9 | Validate/sanitize post_backup_command | backups.py | Medium |

### Medium-Term (Medium - Within 2 weeks)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 10 | CSRF bypass for JSON/multipart | app.py | Medium |
| 11 | Logo/signature path traversal | settings.py | Low |
| 12 | Timing attack in verify_password | database.py | Low |
| 13 | Add model hash verification | assistant.py | Low |
| 14 | Secure temp file handling | statements.py | Medium |
| 15 | Remove X-Forwarded-For trust | auth.py | Low |

### Long-Term (Lower - Within 1 month)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 16 | Entry ownership verification | entries.py | Medium |
| 17 | Attachment access authorization | entries.py | Medium |
| 18 | Password complexity requirements | auth.py | Low |
| 19 | Evaluate sqlcipher3 alternatives | requirements.txt | High |
| 20 | Implement structured security logging | Throughout | High |
| 21 | Add Cache-Control headers | auth.py | Low |
| 22 | Persistent rate limiting | auth.py | Medium |
| 23 | Separate backup encryption key | backup.py | High |

---

## Appendix A: Files Requiring Security Review

| File | Priority | Issues Found |
|------|----------|--------------|
| `web/cli.py` | **Critical** | Network binding, debug mode |
| `utils/backup.py` | **Critical** | Zip Slip, symlink following |
| `web/blueprints/scheduler.py` | **Critical** | AppleScript injection |
| `web/blueprints/statements.py` | **Critical** | AppleScript injection, temp files |
| `web/blueprints/entries.py` | High | Path traversal, missing authorization |
| `web/blueprints/settings.py` | High | Path traversal, file uploads |
| `web/blueprints/backups.py` | High | Directory listing, command execution |
| `web/blueprints/auth.py` | High | Rate limiting, logging, logout |
| `web/app.py` | High | CSRF bypass, session config, network |
| `core/database.py` | Medium | Timing attack, password storage |
| `core/encryption.py` | Medium | Salt reuse, file permissions |
| `ai/assistant.py` | Medium | Model verification, CVE |

---

## Appendix B: Threat Actor Analysis

| Actor | Position | Primary Threats |
|-------|----------|-----------------|
| Network user (coffee shop) | Same WiFi | Full data access via HTTP interception |
| Local user (shared computer) | Same machine | Temp files, backup files, memory dump |
| Malicious backup | Restored file | Zip Slip RCE, data injection |
| Supply chain | Dependencies | CVE-2026-21869, model poisoning |
| Physical access | Unattended device | No screen lock integration |

---

## Appendix C: Compliance Gaps

### HIPAA Technical Safeguards (45 CFR 164.312)

| Requirement | Section | Status | Issue |
|-------------|---------|--------|-------|
| Unique User ID | (a)(2)(i) | N/A | Single-user app |
| Emergency Access | (a)(2)(ii) | N/A | Desktop app |
| Automatic Logoff | (a)(2)(iii) | **Partial** | Configurable timeout, but network exposure |
| Encryption | (a)(2)(iv) | **Pass** | SQLCipher + Fernet |
| Audit Controls | (b) | **Fail** | No auth logging |
| Integrity | (c)(1) | **Pass** | Edit history, locking |
| Auth Verification | (d) | **Partial** | Password only, no MFA |
| Transmission Security | (e)(1) | **Fail** | HTTP only, 0.0.0.0 binding |

---

**Report Generated:** 2026-02-03
**Analysis Framework:** OWASP Top 10 2021, CWE, CVE databases, STRIDE, HIPAA 45 CFR 164.312
**Scope:** Full application source code, dependencies, deployment configuration, threat modeling
