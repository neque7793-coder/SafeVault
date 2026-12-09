# SafeVault
Academic security demonstration for Microsoft's Security and Authentication course. ASP.NET Core 8, Identity, SQLite, JWT and RBAC. Not a production vault or encrypted storage system.

## Local setup (PowerShell)
From the repository root:
```powershell
$bytes = New-Object byte[] 48
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$key = [Convert]::ToBase64String($bytes)
$rng.GetBytes($bytes)
$adminPassword = 'Aa9!' + [Convert]::ToBase64String($bytes)
dotnet user-secrets set 'Jwt:Key' $key --project .\SafeVault\SafeVault.csproj
dotnet user-secrets set 'Admin:Password' $adminPassword --project .\SafeVault\SafeVault.csproj
dotnet build .\SafeVault\SafeVault.csproj
dotnet test .\SafeVault.Tests\SafeVault.Tests.csproj
dotnet run --project .\SafeVault\SafeVault.csproj --no-launch-profile --urls http://localhost:5000
```
Use HTTP only for loopback development; deploy behind HTTPS in real environments. Admin email: admin@safevault.local. Keep the generated password private. User Secrets are development-only, not an encrypted secret vault. Never commit database or secrets.

## Endpoints
- GET /public: anonymous
- POST /auth/register: username, email, password; role is always User
- POST /auth/login: email, password; returns access_token
- GET /profile: valid bearer JWT
- GET /admin: Admin role only
- GET /admin/user-count?email=...: Admin-only parameterized SQLite lookup
- POST /notes: authenticated HTML preview with encoded content (not persisted)

## Tests
13 xUnit integration tests, with independent temporary SQLite databases and generated secrets. Run `dotnet test SafeVault.Tests/SafeVault.Tests.csproj`. GitHub Actions runs the same suite. Results are pending execution; see actual console/Actions output. See COPILOT.md and SECURITY.md for the review.
