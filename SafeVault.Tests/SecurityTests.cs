using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using SafeVault;
using Xunit;

public sealed class SecurityTests : IAsyncLifetime {
    private readonly string db = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".db");
    private readonly string key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    private readonly string password = "Test!" + Guid.NewGuid().ToString("N") + "A9";
    private WebApplicationFactory<Program> factory = null!;
    private HttpClient client = null!;
    private string userToken = "", adminToken = "";
    public async Task InitializeAsync() {
        Environment.SetEnvironmentVariable("ConnectionStrings__Default", $"Data Source={db};Pooling=False");
        Environment.SetEnvironmentVariable("Jwt__Key", key);
        Environment.SetEnvironmentVariable("Admin__Email", "admin@safevault.local");
        Environment.SetEnvironmentVariable("Admin__Password", password);
        factory = new WebApplicationFactory<Program>();
        client = factory.CreateClient();
        var registration = await client.PostAsJsonAsync("/auth/register", new { username = "test_user", email = "user@example.com", password, role = "Admin" });
        Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
        userToken = await Login("user@example.com");
        adminToken = await Login("admin@safevault.local");
    }
    private async Task<string> Login(string email) {
        var response = await client.PostAsJsonAsync("/auth/login", new { email, password });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("access_token").GetString()!;
    }
    private void Authorize(string token) => client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    [Fact] public async Task Public_route() => Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/public")).StatusCode);
    [Fact] public async Task Registration_and_login() { Authorize(userToken); Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/profile")).StatusCode); }
    [Fact] public async Task Reject_invalid_input() {
        foreach (var data in new[] { new { username = "valid_user", email = "bademail", password }, new { username = "<script>", email = "valid@example.com", password } })
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/auth/register", data)).StatusCode);
    }
    [Fact] public async Task Reject_wrong_password() => Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/auth/login", new { email = "user@example.com", password = "IncorrectPassword!123" })).StatusCode);
    [Fact] public async Task Reject_anonymous() => Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/profile")).StatusCode);
    [Fact] public async Task Reject_user_admin_access() { Authorize(userToken); Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/admin")).StatusCode); }
    [Fact] public async Task Allow_admin_access() { Authorize(adminToken); Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/admin")).StatusCode); }
    [Fact] public async Task Reject_privilege_escalation() {
        using var scope = factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var roles = await users.GetRolesAsync((await users.FindByEmailAsync("user@example.com"))!);
        Assert.Contains("User", roles); Assert.DoesNotContain("Admin", roles);
    }
    [Fact] public async Task Sql_injection_is_data() {
        Authorize(adminToken);
        foreach (var pair in new[] { ("user@example.com", 1), ("' OR 1=1 --", 0) }) {
            var response = await client.GetAsync("/admin/user-count?email=" + Uri.EscapeDataString(pair.Item1));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(pair.Item2, (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("count").GetInt32());
        }
    }
    [Fact] public async Task Xss_is_encoded() {
        Authorize(userToken);
        var response = await client.PostAsJsonAsync("/notes", new { content = "<script>alert(1)</script>" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("&lt;script&gt;", html); Assert.DoesNotContain("<script>", html);
    }
    [Fact] public async Task Reject_invalid_jwt() { Authorize("invalid_token"); Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/profile")).StatusCode); }
    [Fact] public async Task Reject_expired_jwt() {
        var token = new JwtSecurityToken(TokenService.Issuer, TokenService.Audience, expires: DateTime.UtcNow.AddMinutes(-5), signingCredentials: new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256));
        Authorize(new JwtSecurityTokenHandler().WriteToken(token));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/profile")).StatusCode);
    }
    [Fact] public async Task Password_hash_is_verified() {
        using var scope = factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var user = (await users.FindByEmailAsync("user@example.com"))!;
        Assert.False(string.IsNullOrWhiteSpace(user.PasswordHash)); Assert.NotEqual(password, user.PasswordHash);
        Assert.True(await users.CheckPasswordAsync(user, password));
    }
    public async Task DisposeAsync() {
        client?.Dispose(); if (factory is not null) await factory.DisposeAsync();
        foreach (var name in new[] { "ConnectionStrings__Default", "Jwt__Key", "Admin__Email", "Admin__Password" }) Environment.SetEnvironmentVariable(name, null);
        if (File.Exists(db)) File.Delete(db);
    }
}
