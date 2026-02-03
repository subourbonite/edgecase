# Security Vulnerability Analysis Report

## EdgeCase Equalizer - Comprehensive Security Assessment

**Analysis Date:** 2026-02-03
**Methodology:** OWASP Top 10, Dependency Security Bulletins, Static Code Analysis, Cryptographic Review

---

## Executive Summary

This comprehensive security analysis of the EdgeCase Equalizer application identified **27 vulnerabilities** across multiple categories. The application is a Flask-based practice management system for psychotherapists with SQLCipher database encryption, AI integration, and macOS Calendar integration.

### Risk Summary

| Severity | Count | Key Issues |
|----------|-------|------------|
| **Critical** | 4 | Zip Slip vulnerability, arbitrary file read, unmaintained AI dependencies |
| **High** | 6 | AppleScript command injection, CSRF bypass, path traversal, timing attacks |
| **Medium** | 9 | Various auth, session, and configuration issues |
| **Low** | 8 | Minor security improvements recommended |

---

## Table of Contents

1. [Critical Vulnerabilities](#1-critical-vulnerabilities)
2. [High Severity Vulnerabilities](#2-high-severity-vulnerabilities)
3. [Medium Severity Vulnerabilities](#3-medium-severity-vulnerabilities)
4. [Low Severity Vulnerabilities](#4-low-severity-vulnerabilities)
5. [Dependency Security Analysis](#5-dependency-security-analysis)
6. [Positive Security Findings](#6-positive-security-findings)
7. [Remediation Priority Matrix](#7-remediation-priority-matrix)

---

## 1. Critical Vulnerabilities

### 1.1 Zip Slip Vulnerability in Backup Restore
**CVSS Estimate:** 9.8 (Critical)
**File:** `utils/backup.py:554-564`

**Description:** The backup restore function uses `zf.extract()` without validating that extracted file paths remain within the intended directory. A malicious backup archive with entries like `../../../etc/cron.d/backdoor` could write files anywhere on the filesystem.

```python
for name in zf.namelist():
    if name != '_backup_metadata.json':
        zf.extract(name, RESTORE_STAGING_DIR)  # VULNERABLE
```

**Impact:** Arbitrary file write, remote code execution, complete system compromise.

**Remediation:**
```python
import zipfile
import os

for member in zf.namelist():
    # Validate path stays within staging directory
    target_path = os.path.join(RESTORE_STAGING_DIR, member)
    abs_target = os.path.abspath(target_path)
    abs_staging = os.path.abspath(RESTORE_STAGING_DIR)

    if not abs_target.startswith(abs_staging + os.sep):
        raise ValueError(f"Path traversal detected: {member}")

    zf.extract(member, RESTORE_STAGING_DIR)
```

---

### 1.2 Arbitrary File Read via Attachment Path Handling
**CVSS Estimate:** 8.6 (Critical)
**File:** `web/blueprints/entries.py:43-47, 1734-1808`

**Description:** The `resolve_attachment_path()` function accepts absolute paths from the database without validation:

```python
def resolve_attachment_path(filepath):
    if os.path.isabs(filepath):
        return filepath  # DANGEROUS: Returns ANY absolute path
    return str(DATA_ROOT / filepath)
```

**Impact:** If an attacker can manipulate the `filepath` column in the `attachments` table (via SQL injection elsewhere or direct database access), they can read any file on the system including `/etc/passwd`, SSH keys, or the application's secret key.

**Remediation:**
```python
def resolve_attachment_path(filepath):
    # Always resolve relative to DATA_ROOT
    if os.path.isabs(filepath):
        # Strip leading slashes to treat as relative
        filepath = filepath.lstrip('/')

    full_path = (DATA_ROOT / filepath).resolve()

    # Ensure path is within allowed directory
    if not str(full_path).startswith(str(DATA_ROOT.resolve())):
        raise ValueError("Path traversal detected")

    return str(full_path)
```

---

### 1.3 llama-cpp-python CVE-2026-21869 (Unpatched)
**CVSS Score:** 8.8 (High - No Patch Available)
**File:** `ai/assistant.py`

**Description:** The `n_discard` parameter in llama-cpp-python is parsed directly from JSON input without validation. When a negative value is supplied, it causes out-of-bounds memory writes.

**Impact:** Memory corruption, potential remote code execution.

**Status:** No patch available as of 2026-02-03.

**Mitigation:**
- Implement strict input validation for the `n_discard` parameter
- Network segmentation to limit exposure
- Monitor for official patch release

---

### 1.4 Hugging Face Model Supply Chain Risk
**CVSS Estimate:** 8.0 (Critical Architectural Risk)
**File:** `ai/assistant.py:196-201`

**Description:** AI models are downloaded from Hugging Face without hash verification:

```python
hf_hub_download(
    repo_id=MODEL_REPO,
    filename=MODEL_FILENAME,
    local_dir=MODEL_DIR,
    local_dir_use_symlinks=False,
)
```

**Impact:** A compromised model could execute arbitrary code upon loading.

**Mitigating Factor:** The project downloads `.gguf` files (GGML format), which don't use Python pickle serialization.

**Remediation:**
```python
import hashlib

EXPECTED_HASH = "sha256:..."  # Pin to known good hash

def verify_model_integrity(model_path):
    sha256 = hashlib.sha256()
    with open(model_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    if sha256.hexdigest() != EXPECTED_HASH:
        raise ValueError("Model integrity check failed")
```

---

## 2. High Severity Vulnerabilities

### 2.1 AppleScript Command Injection (Calendar)
**CVSS Estimate:** 7.5
**File:** `web/blueprints/scheduler.py:218-246`

**Description:** Multiple variables are interpolated into AppleScript without proper escaping:

```python
script = f'''
tell application "Calendar"
    tell calendar "{calendar_name}"  # NOT ESCAPED
        set newEvent to make new event with properties {{summary:"{file_number}"...
```

**Impact:** An attacker who can control `file_number`, `calendar_name`, or `meet_link` could execute arbitrary shell commands.

**Remediation:** Apply `escape_applescript_text()` to ALL interpolated values.

---

### 2.2 AppleScript Command Injection (Email)
**CVSS Estimate:** 7.5
**File:** `web/blueprints/statements.py:864-956`

**Description:** Email recipient, PDF path, and email_from fields are not escaped before AppleScript interpolation.

**Remediation:** Apply escaping to all variables interpolated into AppleScript strings.

---

### 2.3 CSRF Bypass for JSON/Multipart Requests
**CVSS Estimate:** 7.0
**File:** `web/app.py:89-95`

**Description:** CSRF protection is bypassed for all JSON and multipart/form-data requests:

```python
if 'application/json' in content_type:
    return  # Skip CSRF
if 'multipart/form-data' in content_type:
    return  # Skip CSRF
```

**Impact:** Attackers can submit state-changing requests from malicious websites when users are logged in.

**Remediation:**
- Require CSRF tokens for all state-changing requests OR
- Implement custom header validation (e.g., `X-Requested-With: XMLHttpRequest`) OR
- Validate Origin/Referer headers

---

### 2.4 Logo/Signature Path Traversal
**CVSS Estimate:** 7.5
**File:** `web/blueprints/settings.py:238-268`

**Description:** The filename from settings is directly joined with `ASSETS_DIR` without validation:

```python
logo_path = ASSETS_DIR / filename  # No path validation!
```

**Impact:** Arbitrary file read if settings table can be manipulated.

**Remediation:** Add path containment validation (see `delete_background()` for correct pattern).

---

### 2.5 Timing Attack in Password Verification
**CVSS Estimate:** 6.5
**File:** `core/database.py:61-63`

**Description:** Password comparison uses `==` operator which short-circuits:

```python
def verify_password(self, password):
    return password == self.password  # Timing vulnerable
```

**Impact:** Theoretical character-by-character password guessing via timing analysis.

**Remediation:**
```python
import hmac
def verify_password(self, password):
    return hmac.compare_digest(password.encode(), self.password.encode())
```

---

### 2.6 sqlcipher3 Unmaintained Dependency
**CVSS Estimate:** 6.0 (Maintenance Risk)
**File:** `requirements.txt`

**Description:** The `sqlcipher3` package has no security policy, explicit "use at your own risk" warning, and no recent updates.

**Impact:** Future vulnerabilities will not be patched.

**Remediation:** Consider migrating to `sqlcipher3-wheels` or `rotki-pysqlcipher3` (actively maintained forks).

---

## 3. Medium Severity Vulnerabilities

### 3.1 Missing Entry Ownership Verification
**File:** `web/blueprints/entries.py:596-903`

Entry edit routes verify that entries exist but do NOT verify that the entry belongs to the client_id in the URL. An attacker could access entries from other clients by manipulating the entry_id.

---

### 3.2 Attachment Access Without Entry Ownership
**File:** `web/blueprints/entries.py:1734-1849`

The `download_attachment` and `view_attachment` routes only check if the attachment exists, not if the authenticated user should have access.

---

### 3.3 Weak Password Complexity Requirements
**File:** `web/blueprints/auth.py:122-125`

Only enforces minimum 8-character length with no requirements for uppercase, lowercase, numbers, or special characters.

---

### 3.4 SESSION_COOKIE_SECURE=False
**File:** `web/app.py:103`

Session cookie can be transmitted over unencrypted HTTP. Should auto-detect HTTPS and set accordingly.

---

### 3.5 In-Memory Rate Limiting
**File:** `web/blueprints/auth.py:19`

Rate limiting state is stored in memory and resets on application restart, allowing attackers to bypass lockout.

---

### 3.6 X-Forwarded-For Header Trusted Unconditionally
**File:** `web/blueprints/auth.py:27-28`

Attackers can send arbitrary IPs in this header to bypass rate limiting.

---

### 3.7 Missing Cache-Control Headers
**File:** `web/blueprints/auth.py:218-230`

No Cache-Control headers on logout or sensitive pages. Browser may cache authenticated content.

---

### 3.8 Arbitrary Directory Listing
**File:** `web/blueprints/backups.py:222-293`

The `/api/backup/list-folders` endpoint can enumerate any directory on the filesystem.

---

### 3.9 Limited Security Logging
**File:** Throughout codebase

Uses `print()` statements for logging. No structured logging, security event logging, or audit trail for data modifications.

---

## 4. Low Severity Vulnerabilities

### 4.1 Secret Key File Permissions
**File:** `web/app.py:35-36`

The `.secret_key` file is created with default permissions, potentially world-readable.

---

### 4.2 Password Stored in Memory
**File:** `core/database.py:30`

Database password persists in `self.password` for session duration.

---

### 4.3 Logout via GET Request
**File:** `web/blueprints/auth.py:218`

Could be triggered via image tags or embedded content.

---

### 4.4 Per-Installation Salt Reuse
**File:** `core/encryption.py:16-33`

Same salt used for all file encryption operations. No per-file key diversification.

---

### 4.5 No SQLCipher KDF Configuration
**File:** `core/database.py:40-48`

Relies on SQLCipher defaults. Explicit configuration would provide defense-in-depth.

---

### 4.6 Extension-Only File Validation
**File:** `web/blueprints/settings.py`

Upload handlers validate file extension but not magic bytes/content type.

---

### 4.7 Thunderbird Command Injection
**File:** `web/blueprints/statements.py:960-1009`

Incomplete escaping in Thunderbird command line arguments.

---

### 4.8 No Model Integrity Verification
**File:** `ai/assistant.py:183-206`

AI model downloaded without checksum verification.

---

## 5. Dependency Security Analysis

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

## 6. Positive Security Findings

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

---

## 7. Remediation Priority Matrix

### Immediate (Critical - Fix ASAP)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 1 | Zip Slip vulnerability | utils/backup.py | Medium |
| 2 | Arbitrary file read via attachment path | entries.py | Medium |
| 3 | AppleScript command injection (calendar) | scheduler.py | Low |
| 4 | AppleScript command injection (email) | statements.py | Low |

### Short-Term (High - Within 2 weeks)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 5 | CSRF bypass for JSON/multipart | app.py | Medium |
| 6 | Logo/signature path traversal | settings.py | Low |
| 7 | Timing attack in verify_password | database.py | Low |
| 8 | Add model hash verification | assistant.py | Low |

### Medium-Term (Medium - Within 1 month)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 9 | Entry ownership verification | entries.py | Medium |
| 10 | Attachment access authorization | entries.py | Medium |
| 11 | Password complexity requirements | auth.py | Low |
| 12 | Evaluate sqlcipher3 alternatives | requirements.txt | High |
| 13 | Directory listing restriction | backups.py | Low |

### Long-Term (Low - Within 3 months)

| # | Issue | File | Effort |
|---|-------|------|--------|
| 14 | Implement structured security logging | Throughout | High |
| 15 | Add Cache-Control headers | auth.py | Low |
| 16 | Persistent rate limiting | auth.py | Medium |
| 17 | Auto-detect HTTPS for secure cookies | app.py | Low |
| 18 | Set explicit file permissions | app.py, encryption.py | Low |

---

## Appendix: Files Requiring Security Review

| File | Priority | Issues Found |
|------|----------|--------------|
| `utils/backup.py` | Critical | Zip Slip, symlink following |
| `web/blueprints/scheduler.py` | Critical | AppleScript injection |
| `web/blueprints/statements.py` | Critical | AppleScript injection, Thunderbird injection |
| `web/blueprints/entries.py` | High | Path traversal, missing authorization |
| `web/blueprints/settings.py` | High | Path traversal, file uploads |
| `web/blueprints/backups.py` | High | Directory listing |
| `web/blueprints/auth.py` | Medium | Rate limiting, logout |
| `core/database.py` | Medium | Timing attack, password storage |
| `web/app.py` | Medium | CSRF bypass, session config |
| `core/encryption.py` | Low | Salt reuse, file permissions |
| `ai/assistant.py` | Low | Model verification |

---

**Report Generated:** 2026-02-03
**Analysis Framework:** OWASP Top 10 2021, CWE, CVE databases, Static code analysis
**Scope:** Full application source code and dependencies
