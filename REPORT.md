# Secure Code Review Report

**Target:** `vulnerable_app/app.py`, a small Python/Flask web app written as an intentionally vulnerable audit target
**Methods:** manual line-by-line review and static analysis with Bandit
**Date:** 27 December 2026

## Summary
| ID | Finding | Severity | OWASP Top 10 (2021) | Line | Found by |
|----|---------|----------|---------------------|------|----------|
| F1 | SQL injection in login | Critical | A03 Injection | 36 | Bandit B608 + manual |
| F2 | OS command injection in `/ping`, no authentication | Critical | A03 Injection | 52 | Bandit B602 + manual |
| F3 | Debugger enabled and bound to all interfaces | Critical | A05 Misconfiguration | 63 | Bandit B201, B104 |
| F4 | Unsalted MD5 password hashing | High | A02 Cryptographic Failures | 26, 35 | Bandit B324 |
| F5 | Path traversal in `/file` | High | A01 Broken Access Control | 57 | Manual only |
| F6 | Hardcoded secret key allows forged sessions | High | A07 Authentication Failures | 10 | Bandit B105 |
| F7 | Reflected XSS in `/hello` | Medium | A03 Injection | 46 | Manual only |
| F8 | No input validation or CSRF protection, no security headers | Medium | A04 / A05 | 23-39 | Manual only |

Severity is the reviewer's judgement of impact and ease of abuse.

## Findings

### F1. SQL injection
**Code:** the query is built with an f-string from user input.
**Impact:** crafted input changes the query and can bypass the password check.
**Fix:** parameterised query; compare the password hash in Python.

### F2. Command injection
**Code:** `check_output("ping -c 1 " + host, shell=True)`
**Impact:** shell metacharacters in `host` run arbitrary commands on the server.
**Fix:** require login, parse `host` as an IPv4 address, allow loopback only, pass an argument list without a shell, set a timeout.

### F3. Debug mode on a public interface
**Impact:** exposes stack traces and an interactive debugger that can execute code.
**Fix:** `debug=False`, bind to `127.0.0.1`; in production use a WSGI server behind HTTPS.

### F4. Weak password hashing
**Impact:** MD5 is very fast and unsalted here, so a leaked database is easy to crack.
**Fix:** `werkzeug.security.generate_password_hash` (salted scrypt by default).

### F5. Path traversal
**Impact:** a name containing `../` reads files outside the `public` folder, including source code.
**Fix:** `send_from_directory`, which rejects paths that leave the folder.

### F6. Hardcoded secret
**Impact:** anyone who reads the repository can sign their own session cookie.
**Fix:** load `SECRET_KEY` from the environment, with a random fallback for development.

### F7. Reflected XSS
**Impact:** a crafted link runs JavaScript in the victim's browser.
**Fix:** `markupsafe.escape` (or Jinja templates) and a Content-Security-Policy.

### F8. Missing hardening
**Fix applied:** username and password length rules, request size limit, duplicate-user handling, `HttpOnly`/`Secure`/`SameSite=Strict` cookies, security headers, session reset at login.

## Verification
- Bandit on the original: 8 issues (4 High, 2 Medium, 2 Low). See `bandit_vulnerable.txt`.
- Bandit on the fixed version: 0 issues, with 3 `# nosec` suppressions on the `subprocess` import and call (fixed argument list, validated IP). See `bandit_secure.txt`.
- `pytest`: 9 tests of the fixed app pass.
- Bandit did not report F5, F7 or the missing protections, so manual review is necessary.

## Remaining risks
- No rate limiting or account lockout (consider Flask-Limiter).
- CSRF is reduced by `SameSite=Strict`, but token-based protection (Flask-WTF) is recommended.
- No security logging or monitoring.
- `/register` reveals whether a username exists.

## Secure coding practices
Never build SQL or shell commands from strings; validate input and encode output; keep secrets out of code; use proven libraries for passwords; disable debug in production; run static analysis and dependency audits (`pip-audit`) in CI.
