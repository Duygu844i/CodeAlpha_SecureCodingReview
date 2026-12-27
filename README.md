# CodeAlpha_SecureCodingReview

Security audit of a Python/Flask application (CodeAlpha Cyber Security Internship, Task 3).

> **Warning:** `vulnerable_app/` is intentionally insecure. Do not deploy it or expose it to a network.

| Path | Content |
|------|---------|
| `REPORT.md` | Findings, severity, remediation |
| `vulnerable_app/` | Audit target |
| `secure_app/` | Fixed version |
| `test_security.py` | Security regression tests |
| `bandit_*.txt` | Static analysis output, before and after |

## Run
```bash
pip install -r requirements.txt
pytest
bandit -r vulnerable_app
bandit -r secure_app
python secure_app/app.py
```
The fixed app sets `Secure` cookies, so browser login sessions need HTTPS or `localhost` in a browser that allows it. The `/ping` route uses Linux/macOS `ping` options.
