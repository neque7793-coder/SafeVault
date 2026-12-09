# Security review
| Finding | Applied correction |
|---|---|
| SQL injection from string concatenation | Parameterized SQLite command; positive and malicious-input tests |
| XSS from raw HTML output | Encode untrusted content at the HTML text output boundary |
| Missing input checks | Username allowlist, email validation, password length and Identity rules |
| Hardcoded administrator credentials | External configuration and random development secrets |
| Ambiguous JWT scheme and validation | Explicit bearer scheme, issuer, audience, signature, expiration and HS256 checks |
| Unchecked role assignment | Transactional registration; only User assigned, administrator seeded separately |
| Information disclosure on errors | Built-in exception handler and problem details |
| Database initialization without migrations | EnsureCreated for a fresh academic database |
| Plaintext passwords | Identity PBKDF2 password hashing and verification |

Limitations: local academic demonstration; no persistent notes, MFA, JWT revocation, email confirmation or production deployment. Use HTTPS, production secret storage, migrations, backups, rate limiting and dependency maintenance before real use. JWTs remain valid until expiry. Tests are prepared, not yet executed in the authoring environment.
