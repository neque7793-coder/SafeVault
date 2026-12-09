using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.Security.Claims;
using System.Text;
using SafeVault;

var builder = WebApplication.CreateBuilder(args);
var connection = builder.Configuration.GetConnectionString("Default") ?? "Data Source=SafeVault.db";
var secret = builder.Configuration["Jwt:Key"] ?? throw new InvalidOperationException("Configure Jwt:Key");
if (Encoding.UTF8.GetByteCount(secret) < 32) throw new InvalidOperationException("JWT key must have at least 32 bytes");
var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secret));
builder.Services.AddDbContext<ApplicationDbContext>(o => o.UseSqlite(connection));
builder.Services.AddIdentityCore<IdentityUser>(o => {
    o.User.RequireUniqueEmail = true;
    o.Password.RequiredLength = 12;
    o.Lockout.MaxFailedAccessAttempts = 5;
}).AddRoles<IdentityRole>().AddEntityFrameworkStores<ApplicationDbContext>().AddSignInManager();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o => {
    o.MapInboundClaims = false;
    o.TokenValidationParameters = new TokenValidationParameters {
        ValidateIssuer = true, ValidIssuer = TokenService.Issuer,
        ValidateAudience = true, ValidAudience = TokenService.Audience,
        ValidateIssuerSigningKey = true, IssuerSigningKey = key,
        ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true,
        ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 }, ClockSkew = TimeSpan.Zero,
        NameClaimType = "sub", RoleClaimType = "role"
    };
});
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.Services.AddSingleton(new TokenService(key));
builder.Services.AddSingleton(new SafeQueryService(connection));
var app = builder.Build();
app.UseExceptionHandler();
app.Use(async (context, next) => {
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    await next();
});
using (var scope = app.Services.CreateScope()) {
    await scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().Database.EnsureCreatedAsync();
    await DbInitializer.InitializeAsync(scope.ServiceProvider, builder.Configuration);
}
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/", () => Results.Ok(new { service = "SafeVault" }));
app.MapGet("/public", () => Results.Ok("Public API"));
app.MapAuthEndpoints();
app.MapGet("/profile", (ClaimsPrincipal user) => Results.Ok(new { id = user.FindFirstValue("sub"), roles = user.FindAll("role").Select(c => c.Value) })).RequireAuthorization();
app.MapGet("/admin", () => Results.Ok("Admin area")).RequireAuthorization(p => p.RequireRole("Admin"));
app.MapGet("/admin/user-count", async (string email, SafeQueryService service) => {
    if (email.Length > 256) return Results.BadRequest();
    return Results.Ok(new { count = await service.CountUsersAsync(email) });
}).RequireAuthorization(p => p.RequireRole("Admin"));
app.MapPost("/notes", (NoteRequest request) => {
    if (string.IsNullOrWhiteSpace(request.Content) || request.Content.Length > 2000) return Results.BadRequest();
    var encoded = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(request.Content);
    return Results.Content($"<!doctype html><html><body><p>{encoded}</p></body></html>", "text/html; charset=utf-8");
}).RequireAuthorization();
app.Run();
public partial class Program { }
