using SecureJournal.Web.Components;
using SecureJournal.Web.Services;
using SecureJournal.Web.Infrastructure;
using SecureJournal.Web.Infrastructure.Logging;
using SecureJournal.Core.Application;
using SecureJournal.Core.Security;
using Microsoft.Extensions.Logging;
using SecureJournal.Web.Infrastructure.Persistence;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);
EnvironmentConfigurationOverrides.Apply(builder.Configuration);
EnvironmentConfigurationOverrides.ApplyWebHostPortOverride(builder);

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
});

builder.Logging.ClearProviders();
builder.Logging.AddConfiguration(builder.Configuration.GetSection("Logging"));
var consoleLoggingSettings = ConsoleLoggingSettings.FromConfiguration(builder.Configuration);
if (consoleLoggingSettings.Enabled)
{
    builder.Logging.AddConsole();
}
builder.Logging.AddDebug();
var sqlQueryLoggingSettings = SqlQueryLoggingSettings.FromConfiguration(builder.Configuration);
if (!sqlQueryLoggingSettings.Enabled)
{
    builder.Logging.AddFilter("Microsoft.EntityFrameworkCore.Database.Command", LogLevel.Warning);
}
var appInsightsEnabled = bool.TryParse(builder.Configuration["ApplicationInsights:Enabled"], out var parsedEnableAppInsights)
    && parsedEnableAppInsights;
var fileLoggingSettings = FileLoggingSettings.FromConfiguration(builder.Configuration);
if (fileLoggingSettings.Enabled)
{
    builder.Logging.AddProvider(new SimpleFileLoggerProvider(builder.Environment.ContentRootPath, fileLoggingSettings));
}

var requestLoggingSettings = RequestLoggingSettings.FromConfiguration(builder.Configuration);
var useProductionAppDatabase = bool.TryParse(builder.Configuration["Persistence:EnableProductionAppDatabase"], out var parsedProdAppDb)
    && parsedProdAppDb;
var useProductionIdentityDatabase = bool.TryParse(builder.Configuration["Persistence:EnableProductionIdentityDatabase"], out var parsedProdIdentityDb)
    && parsedProdIdentityDb;
var enableAspNetIdentity = bool.TryParse(builder.Configuration["Authentication:EnableAspNetIdentity"], out var parsedEnableIdentity) && parsedEnableIdentity;
var enableOidc = bool.TryParse(builder.Configuration["Authentication:EnableOidc"], out var parsedEnableOidc) && parsedEnableOidc;
var authStackEnabled = enableAspNetIdentity && useProductionIdentityDatabase;

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<IChecksumService, Sha256ChecksumService>();
builder.Services.AddSingleton<IJournalFieldEncryptor>(sp =>
    JournalEncryption.Create(sp.GetRequiredService<IConfiguration>(), () =>
    {
        // Only needed on first use of an automatically managed seed directory.
        using var scope = sp.CreateScope();
        return scope.ServiceProvider.GetRequiredService<IPrototypeDataStore>().HasPostQuantumEntries();
    }, sp.GetRequiredService<ILogger<Program>>()));
builder.Services.AddSingleton<IAuditFieldEncryptor, PlaintextAuditFieldEncryptor>();
builder.Services.AddSingleton<IJournalEntryRecordFactory, JournalEntryRecordFactory>();
builder.Services.AddSingleton<IAuditLogRecordFactory, AuditLogRecordFactory>();
builder.Services.AddSingleton<IRecordViewMapper, RecordViewMapper>();
builder.Services.AddSingleton<IExportContentFormatter, ExportContentFormatter>();
builder.Services.AddSingleton<PrototypeSharedState>();
builder.Services.AddSingleton<PrototypeSessionRegistry>();
builder.Services.AddSingleton(_ => OidcRoleGroupMappings.FromConfiguration(builder.Configuration));
if (useProductionAppDatabase)
{
    builder.Services.AddScoped<IPrototypeDataStore, EfCorePrototypeStore>();
}
else
{
    builder.Services.AddSingleton<SqlitePrototypeStore>();
    builder.Services.AddScoped<IPrototypeDataStore>(sp => sp.GetRequiredService<SqlitePrototypeStore>());
}
builder.Services.AddScoped<ISecureJournalAppService, SecureJournalAppService>();
builder.Services.AddScoped<ProjectCreateWizardState>();
builder.Services.AddScoped<PrototypeSessionCookieCoordinator>();
builder.Services.AddProductionIdentityAndDatabaseFoundation(builder.Configuration);
if (appInsightsEnabled)
{
    builder.Services.AddApplicationInsightsTelemetry(options =>
    {
        var connectionString = builder.Configuration["ApplicationInsights:ConnectionString"];
        if (!string.IsNullOrWhiteSpace(connectionString))
        {
            options.ConnectionString = connectionString;
        }
    });
}
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    TrustedProxyConfiguration.Apply(options, builder.Configuration);
});

var app = builder.Build();
var oidcRoleMappings = app.Services.GetRequiredService<OidcRoleGroupMappings>();
app.Logger.LogInformation(
    "OIDC role-group mappings configured: GroupClaimType={GroupClaimType}, RolesMapped={RolesMapped}",
    oidcRoleMappings.GroupClaimType,
    oidcRoleMappings.RoleGroups.Count);

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}
app.UseForwardedHeaders();
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseHttpsRedirection();
app.Use(async (context, next) =>
{
    if (HttpMethods.IsGet(context.Request.Method) &&
        context.Request.Path.Equals("/health", StringComparison.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync("Healthy");
        return;
    }

    await next();
});
app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        var headers = context.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
        headers["X-Permitted-Cross-Domain-Policies"] = "none";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";

        // Blazor Server requires self scripts + websocket connectivity; ImportMap emits inline script content.
        var connectSrc = app.Environment.IsDevelopment()
            ? "connect-src 'self' ws: wss:; "
            : "connect-src 'self' wss:; ";

        headers["Content-Security-Policy"] = context.Request.Path.StartsWithSegments("/attachments")
            ? "sandbox; default-src 'none'"
            : "default-src 'self'; " +
            "base-uri 'self'; " +
            "object-src 'none'; " +
            "frame-ancestors 'none'; " +
            "form-action 'self'; " +
            "img-src 'self' data: blob:; " +
            "style-src 'self' 'unsafe-inline'; " +
            "script-src 'self' 'unsafe-inline'; " +
            connectSrc +
            "font-src 'self' data:;";

        if (context.Request.IsHttps && !headers.ContainsKey("Strict-Transport-Security"))
        {
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
        }

        return Task.CompletedTask;
    });

    await next();
});
app.Use(async (context, next) =>
{
    var path = context.Request.Path.Value ?? string.Empty;
    var isAssetRequest = HttpMethods.IsGet(context.Request.Method) && (
        path == "/" ||
        path.StartsWith("/_framework/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/js/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/Components/", StringComparison.OrdinalIgnoreCase));
    var shouldLogPosts = requestLoggingSettings.Mode is RequestLoggingMode.PostsOnly or RequestLoggingMode.Verbose;
    var shouldLogAssetRequest = requestLoggingSettings.Mode == RequestLoggingMode.Verbose && isAssetRequest;

    if (shouldLogPosts && HttpMethods.IsPost(context.Request.Method))
    {
        app.Logger.Log(
            requestLoggingSettings.LogLevel,
            "POST request received: {Path} ContentType={ContentType}",
            context.Request.Path,
            context.Request.ContentType ?? "(none)");
    }
    else if (shouldLogAssetRequest)
    {
        app.Logger.Log(
            requestLoggingSettings.LogLevel,
            "GET request received: {Path}",
            context.Request.Path);
    }

    await next();

    if (shouldLogPosts && HttpMethods.IsPost(context.Request.Method))
    {
        app.Logger.Log(
            requestLoggingSettings.LogLevel,
            "POST request completed: {Path} -> {StatusCode}",
            context.Request.Path,
            context.Response.StatusCode);
    }
    else if (shouldLogAssetRequest)
    {
        app.Logger.Log(
            requestLoggingSettings.LogLevel,
            "GET request completed: {Path} -> {StatusCode} ContentType={ContentType}",
            context.Request.Path,
            context.Response.StatusCode,
            context.Response.ContentType ?? "(none)");
    }
});

app.UseStaticFiles();
if (authStackEnabled)
{
    app.UseAuthentication();
    app.Use(async (context, next) =>
    {
        if (context.User.Identity?.IsAuthenticated == true)
        {
            var path = context.Request.Path;
            var skipValidation =
                path.StartsWithSegments("/_framework", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/_blazor", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/css", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/js", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/auth/local-login", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/auth/logout", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWithSegments("/auth/oidc-login", StringComparison.OrdinalIgnoreCase);

            if (!skipValidation)
            {
                var journalApp = context.RequestServices.GetRequiredService<ISecureJournalAppService>();
                var hasCurrentUser = await journalApp.HasCurrentUserAsync(context.RequestAborted);
                if (!hasCurrentUser)
                {
                    await context.SignOutAsync(IdentityConstants.ApplicationScheme);

                    if (HttpMethods.IsGet(context.Request.Method) &&
                        !path.StartsWithSegments("/login", StringComparison.OrdinalIgnoreCase))
                    {
                        context.Response.Redirect("/login?error=Account%20is%20disabled%20or%20no%20longer%20valid.");
                        return;
                    }
                }
            }
        }

        await next();
    });
    app.UseAuthorization();
}
else if (enableAspNetIdentity)
{
    app.Logger.LogWarning(
        "Authentication:EnableAspNetIdentity=true but Persistence:EnableProductionIdentityDatabase=false. Authentication middleware and auth endpoints are disabled for this startup.");
}

// Request tokens are bound to the current principal. Authentication must run
// before either validation or token issuance, including tokens rendered by the
// Blazor layout after a full page load.
app.UseAntiforgery();
app.Use(async (context, next) =>
{
    if (HttpMethods.IsGet(context.Request.Method) &&
        !context.Request.Path.StartsWithSegments("/_framework", StringComparison.OrdinalIgnoreCase) &&
        !context.Request.Path.StartsWithSegments("/_blazor", StringComparison.OrdinalIgnoreCase))
    {
        var antiforgery = context.RequestServices.GetRequiredService<IAntiforgery>();
        antiforgery.GetAndStoreTokens(context);
    }

    await next();
});

if (authStackEnabled)
{
    static string SafeLocal(string? path, string fallback)
        => !string.IsNullOrWhiteSpace(path) && Microsoft.AspNetCore.Http.HttpResults.RedirectHttpResult.IsLocalUrl(path)
            ? path
            : fallback;

    static IResult RedirectWithError(string path, string message)
    {
        var safePath = SafeLocal(path, "/login");
        var separator = safePath.Contains('?') ? '&' : '?';
        var encodedError = Uri.EscapeDataString(message);
        return Results.LocalRedirect($"{safePath}{separator}error={encodedError}");
    }

    app.MapPost("/auth/local-login", async (HttpContext httpContext, IAntiforgery antiforgery, ISecureJournalAppService journalApp, PrototypeSessionCookieCoordinator sessionCookies) =>
    {
        var username = string.Empty;
        var safeFailurePath = "/login";

        try
        {
            await antiforgery.ValidateRequestAsync(httpContext);

            var form = await httpContext.Request.ReadFormAsync();
            username = (form["username"].ToString() ?? string.Empty).Trim();
            var password = form["password"].ToString() ?? string.Empty;
            var returnUrl = form["returnUrl"].ToString();
            var failurePath = form["failurePath"].ToString();
            var safeReturnUrl = SafeLocal(returnUrl, "/projects");
            safeFailurePath = SafeLocal(failurePath, "/login");

            var result = await journalApp.TryLocalLoginAsync(username, password, httpContext.RequestAborted);
            if (result.Success)
            {
                await sessionCookies.PersistCurrentLoginAsync();
                return Results.LocalRedirect(safeReturnUrl);
            }

            return RedirectWithError(safeFailurePath, result.Message ?? "Login failed.");
        }
        catch (AntiforgeryValidationException ex)
        {
            app.Logger.LogWarning(ex, "Local login rejected due to invalid antiforgery token");
            return RedirectWithError("/login", "Your session expired. Please sign in again.");
        }
        catch (Exception ex)
        {
            app.Logger.LogError(ex, "Local login endpoint failed for username {Username}", username);
            return RedirectWithError(safeFailurePath, "Login failed due to a server error.");
        }
    });

    app.MapPost("/auth/logout", async (HttpContext httpContext, IAntiforgery antiforgery) =>
    {
        try
        {
            await antiforgery.ValidateRequestAsync(httpContext);
            var form = await httpContext.Request.ReadFormAsync();
            var returnUrl = form["returnUrl"].ToString();
            await httpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
            var safeReturnUrl = SafeLocal(returnUrl, "/");
            return Results.LocalRedirect(safeReturnUrl);
        }
        catch (AntiforgeryValidationException ex)
        {
            app.Logger.LogWarning(ex, "Logout rejected due to invalid antiforgery token");
            return RedirectWithError("/login", "Your session expired. Please sign in again.");
        }
        catch (Exception ex)
        {
            app.Logger.LogError(ex, "Logout endpoint failed");
            return RedirectWithError("/login", "Sign out failed. Please retry.");
        }
    });

    app.MapGet("/auth/oidc-login", (HttpContext httpContext, string? returnUrl) =>
    {
        if (!enableOidc)
        {
            return Results.Redirect("/");
        }

        var safeReturnUrl = SafeLocal(returnUrl, "/projects");

        return Results.Challenge(
            new AuthenticationProperties { RedirectUri = safeReturnUrl },
            authenticationSchemes: new[] { "oidc" });
    });
}

app.MapStaticAssets();
app.MapGet("/attachments/{attachmentId:guid}", async (Guid attachmentId, HttpContext context, ISecureJournalAppService journalApp) =>
{
    var statusPages = context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>();
    if (statusPages is not null) statusPages.Enabled = false;
    context.Response.Headers.CacheControl = "no-store, private";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Content-Security-Policy"] = "sandbox";
    if (!await journalApp.HasCurrentUserAsync(context.RequestAborted)) return Results.Unauthorized();
    try
    {
        var file = journalApp.DownloadJournalAttachment(attachmentId);
        // Never trust a supplied MIME type or render uploaded HTML/SVG in the app origin.
        return Results.File(file.Content, "application/octet-stream", file.FileName, enableRangeProcessing: false);
    }
    catch (UnauthorizedAccessException)
    {
        // Missing and inaccessible IDs have the same response.
        return Results.NotFound();
    }
});

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

try
{
    await app.InitializeProductionIdentityDatabaseAsync();
    _ = app.Services.GetRequiredService<IJournalFieldEncryptor>();
    // Load the shared journal state and verify its keys before reporting healthy.
    using var scope = app.Services.CreateScope();
    _ = scope.ServiceProvider.GetRequiredService<ISecureJournalAppService>();
}
catch (Exception ex)
{
    app.Logger.LogCritical(ex, "Application startup failed while initializing databases.");
    throw;
}

app.Run();

public partial class Program { }

internal sealed record ConsoleLoggingSettings(bool Enabled)
{
    public static ConsoleLoggingSettings FromConfiguration(IConfiguration configuration)
    {
        var enabled = !bool.TryParse(configuration["Logging:Console:Enabled"], out var parsedEnabled) || parsedEnabled;
        return new ConsoleLoggingSettings(enabled);
    }
}

internal sealed record SqlQueryLoggingSettings(bool Enabled)
{
    public static SqlQueryLoggingSettings FromConfiguration(IConfiguration configuration)
    {
        var enabled = bool.TryParse(configuration["Logging:SqlQueries:Enabled"], out var parsedEnabled) && parsedEnabled;
        return new SqlQueryLoggingSettings(enabled);
    }
}

internal enum RequestLoggingMode
{
    None,
    PostsOnly,
    Verbose
}

internal sealed record RequestLoggingSettings(RequestLoggingMode Mode, LogLevel LogLevel)
{
    public static RequestLoggingSettings FromConfiguration(IConfiguration configuration)
    {
        var modeText = configuration["Logging:RequestLogging:Mode"];
        var levelText = configuration["Logging:RequestLogging:Level"];

        var mode = Enum.TryParse<RequestLoggingMode>(modeText, ignoreCase: true, out var parsedMode)
            ? parsedMode
            : RequestLoggingMode.PostsOnly;
        var level = Enum.TryParse<LogLevel>(levelText, ignoreCase: true, out var parsedLevel)
            ? parsedLevel
            : LogLevel.Information;

        return new RequestLoggingSettings(mode, level);
    }
}
