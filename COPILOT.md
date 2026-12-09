# Microsoft Copilot usage
Three actual conversations/prompts were supplied during the coursework. Their responses were reviewed before integration.

1. Secure coding: asked for input validation, parameterized SQLite queries, XSS encoding, password hashing and error handling. Copilot suggested InputValidator, PasswordHasher, parameter binding and HtmlEncoder. Review found missing database initialization and no functional XSS endpoint.
2. Authentication and authorization: asked for Identity, JWT, Admin/User roles, public/protected routes, role escalation prevention and external secrets. Copilot proposed IdentityDbContext, role initialization, JWT generator and role-protected endpoints. Review found a hardcoded admin password, incomplete bearer scheme configuration, unchecked role assignments and unused validation.
3. Debugging and testing: asked Copilot to fix those issues and produce security tests. It proposed secret configuration, strict token validation, role result checks, XSS encoding, migrations and xUnit test snippets. The snippets had incomplete fixtures and assertions; they were integrated into complete tests with isolated databases, actual authentication and assertions.

Final integration assisted by ChatGPT. Changes beyond Copilot: EnsureCreated for this academic database instead of migrations, explicit default JWT bearer scheme, transactional registration, actual encoded HTML response, random secrets, and newer pinned 8.0 package versions. No test results are claimed until executed.
