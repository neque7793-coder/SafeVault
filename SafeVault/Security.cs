using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace SafeVault;
public sealed class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : IdentityDbContext(options) { }
public record RegisterRequest(string? Username, string? Email, string? Password);
public record LoginRequest(string? Email, string? Password);
public record NoteRequest(string? Content);
public static class InputValidator {
    public static bool Username(string? value) => value is not null && Regex.IsMatch(value, @"\A[A-Za-z0-9_]{3,30}\z");
    public static bool Email(string? value) => value is { Length: > 0 and <= 256 } && new EmailAddressAttribute().IsValid(value);
    public static bool Password(string? value) => value is { Length: >= 12 and <= 128 };
}
public sealed class TokenService(SymmetricSecurityKey key) {
    public const string Issuer = "SafeVault", Audience = "SafeVaultApi";
    public string Generate(IdentityUser user, IList<string> roles) {
        var claims = new List<Claim> { new("sub", user.Id), new("jti", Guid.NewGuid().ToString()) };
        claims.AddRange(roles.Select(r => new Claim("role", r)));
        return new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(Issuer, Audience, claims,
            expires: DateTime.UtcNow.AddMinutes(15), signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256)));
    }
}
public sealed class SafeQueryService(string connectionString) {
    public async Task<int> CountUsersAsync(string email) {
        await using var connection = new SqliteConnection(connectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM AspNetUsers WHERE Email = $email";
        command.Parameters.AddWithValue("$email", email);
        return Convert.ToInt32(await command.ExecuteScalarAsync());
    }
}
public static class DbInitializer {
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration config) {
        var roles = services.GetRequiredService<RoleManager<IdentityRole>>();
        var users = services.GetRequiredService<UserManager<IdentityUser>>();
        foreach (var role in new[] { "Admin", "User" })
            if (!await roles.RoleExistsAsync(role)) Check(await roles.CreateAsync(new IdentityRole(role)));
        var email = config["Admin:Email"] ?? "admin@safevault.local";
        var password = config["Admin:Password"] ?? throw new InvalidOperationException("Configure Admin:Password");
        var existing = await users.FindByEmailAsync(email);
        if (existing is not null) {
            if (!await users.IsInRoleAsync(existing, "Admin")) throw new InvalidOperationException("Admin email already belongs to a non-admin account");
            return;
        }
        var admin = new IdentityUser { UserName = "safevault_admin", Email = email };
        Check(await users.CreateAsync(admin, password));
        Check(await users.AddToRoleAsync(admin, "Admin"));
    }
    private static void Check(IdentityResult result) {
        if (!result.Succeeded) throw new InvalidOperationException("Identity initialization failed");
    }
}
public static class AuthEndpoints {
    public static void MapAuthEndpoints(this WebApplication app) {
        app.MapPost("/auth/register", async (RegisterRequest request, UserManager<IdentityUser> users, ApplicationDbContext db) => {
            if (!InputValidator.Username(request.Username) || !InputValidator.Email(request.Email) || !InputValidator.Password(request.Password)) return Results.BadRequest(new { error = "Invalid registration" });
            await using var tx = await db.Database.BeginTransactionAsync();
            var user = new IdentityUser { UserName = request.Username, Email = request.Email };
            if (!(await users.CreateAsync(user, request.Password!)).Succeeded) return Results.BadRequest(new { error = "Registration rejected" });
            if (!(await users.AddToRoleAsync(user, "User")).Succeeded) return Results.Problem("Registration failed");
            await tx.CommitAsync();
            return Results.StatusCode(201);
        });
        app.MapPost("/auth/login", async (LoginRequest request, UserManager<IdentityUser> users, SignInManager<IdentityUser> signIn, TokenService tokens) => {
            if (!InputValidator.Email(request.Email) || !InputValidator.Password(request.Password)) return Results.Unauthorized();
            var user = await users.FindByEmailAsync(request.Email!);
            if (user is null || !(await signIn.CheckPasswordSignInAsync(user, request.Password!, true)).Succeeded) return Results.Unauthorized();
            return Results.Ok(new { access_token = tokens.Generate(user, await users.GetRolesAsync(user)) });
        });
    }
}
