using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SecureJournal.Core.Application;
using SecureJournal.Web.Infrastructure.Identity;
using SecureJournal.Web.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using AngleSharp.Html.Parser;
using Xunit;

namespace SecureJournal.Tests;

public sealed class CsrfEndpointIntegrationTests
{
    [Fact]
    public Task AttachmentDownload_RequiresLoginAndForcesDownloadWithNoCaching()
        => VerifyAttachmentDownloadAsync(postQuantum: false);

    [MLKemFact]
    public Task PostQuantumConfiguration_ProtectsJournalAndFileThroughHostedApp()
        => VerifyAttachmentDownloadAsync(postQuantum: true);

    private static async Task VerifyAttachmentDownloadAsync(bool postQuantum)
    {
        await using var factory = new SecureJournalWebAppFactory(postQuantum);
        using var client = factory.CreateSecureClient();
        using var signInPage = await client.GetAsync("/");
        var document = new HtmlParser().ParseDocument(await signInPage.Content.ReadAsStringAsync());
        var token = document.QuerySelector("form[action='/auth/local-login'] input[name='__RequestVerificationToken']")!.GetAttribute("value");
        Guid attachmentId;
        using (var scope = factory.Services.CreateScope())
        {
            var accessor = scope.ServiceProvider.GetRequiredService<IHttpContextAccessor>();
            var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "admin") }, "Identity.Application"));
            var tickets = scope.ServiceProvider.GetRequiredService<InMemoryAuthenticationTicketStore>();
            var ticketId = await tickets.StoreAsync(new AuthenticationTicket(principal,
                new AuthenticationProperties { ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(5) }, "Identity.Application"));
            accessor.HttpContext = new DefaultHttpContext { User = principal };
            var service = scope.ServiceProvider.GetRequiredService<ISecureJournalAppService>();
            var project = service.CreateProject(new CreateProjectRequest { Name = "Download endpoint" });
            var entry = service.CreateJournalEntry(new CreateJournalEntryRequest
            {
                ProjectId = project.ProjectId, Subject = "Untrusted HTML", Description = "Only served as download",
                Attachments = new[] { new JournalAttachmentUpload { FileName = "evil.html", ContentType = "text/html", Content = "<script>alert(1)</script>"u8.ToArray() } }
            });
            attachmentId = entry.Attachments.Single().AttachmentId;
            var store = scope.ServiceProvider.GetRequiredService<IPrototypeDataStore>();
            var storedFile = store.LoadJournalAttachment(attachmentId)!;
            var prefix = postQuantum ? "v2." : "v1.";
            Assert.StartsWith(prefix, store.LoadJournalEntries().Single(e => e.RecordId == entry.RecordId).SubjectCiphertext);
            Assert.StartsWith(prefix, storedFile.FileNameCiphertext);
            Assert.StartsWith(prefix, storedFile.ContentCiphertext);
            accessor.HttpContext = null;
            await tickets.RemoveAsync(ticketId);
        }
        using var unauthorized = await client.GetAsync($"/attachments/{attachmentId}");
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        using var signInContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "admin", ["password"] = "AdminPass123!", ["__RequestVerificationToken"] = token!
        });
        using var login = await client.PostAsync("/auth/local-login", signInContent);
        Assert.Equal(System.Net.HttpStatusCode.Found, login.StatusCode);
        using var download = await client.GetAsync($"/attachments/{attachmentId}");
        Assert.Equal(System.Net.HttpStatusCode.OK, download.StatusCode);
        Assert.Equal("application/octet-stream", download.Content.Headers.ContentType?.MediaType);
        Assert.Equal("attachment", download.Content.Headers.ContentDisposition?.DispositionType);
        Assert.True(download.Headers.CacheControl?.NoStore);
        Assert.Contains("nosniff", download.Headers.GetValues("X-Content-Type-Options"));
        Assert.Contains("sandbox; default-src 'none'", download.Headers.GetValues("Content-Security-Policy"));
        Assert.Equal("<script>alert(1)</script>", await download.Content.ReadAsStringAsync());
        using var missing = await client.GetAsync($"/attachments/{Guid.NewGuid()}");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public async Task LocalLogin_RepeatedFailures_LockOutAccount()
    {
        await using var factory = new SecureJournalWebAppFactory();
        using var client = factory.CreateSecureClient();
        using var signInPage = await client.GetAsync("/");
        var document = new HtmlParser().ParseDocument(await signInPage.Content.ReadAsStringAsync());
        var token = document.QuerySelector("form[action='/auth/local-login'] input[name='__RequestVerificationToken']")?.GetAttribute("value");
        Assert.False(string.IsNullOrWhiteSpace(token));

        for (var attempt = 0; attempt < 6; attempt++)
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = "admin",
                ["password"] = attempt < 5 ? "WrongPassword123!" : "AdminPass123!",
                ["returnUrl"] = "/login-succeeded",
                ["failurePath"] = "/",
                ["__RequestVerificationToken"] = token!
            });
            using var response = await client.PostAsync("/auth/local-login", content);
            Assert.Equal(System.Net.HttpStatusCode.Found, response.StatusCode);
            Assert.StartsWith("/?error=", response.Headers.Location?.ToString());
        }
    }

    [Theory]
    [InlineData("/csrf-logout-success", "/csrf-logout-success")]
    [InlineData("//attacker.example/path", "/")]
    [InlineData("/\\attacker.example/path", "/")]
    [InlineData("https://attacker.example/path", "/")]
    public async Task CSRF_Logout_AcceptsTokenFromAuthenticatedPageAfterReload(string returnUrl, string expectedLocation)
    {
        await using var factory = new SecureJournalWebAppFactory();
        using var client = factory.CreateSecureClient();
        var parser = new HtmlParser();

        using var signInPage = await client.GetAsync("/");
        Assert.True(signInPage.IsSuccessStatusCode, await DescribeResponseAsync(signInPage));
        var signInDocument = parser.ParseDocument(await signInPage.Content.ReadAsStringAsync());
        var signInToken = signInDocument.QuerySelector("form[action='/auth/local-login'] input[name='__RequestVerificationToken']")?.GetAttribute("value");
        Assert.False(string.IsNullOrWhiteSpace(signInToken));

        using var signInContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "admin",
            ["password"] = "AdminPass123!",
            ["returnUrl"] = "/projects",
            ["__RequestVerificationToken"] = signInToken!
        });
        using var signInResponse = await client.PostAsync("/auth/local-login", signInContent);
        Assert.Equal(System.Net.HttpStatusCode.Found, signInResponse.StatusCode);
        Assert.Equal("/projects", signInResponse.Headers.Location?.ToString());

        // Each full page request must issue a token bound to the authenticated
        // principal, rather than reusing a token created before authentication.
        using var projectsPage = await client.GetAsync("/projects");
        Assert.True(projectsPage.IsSuccessStatusCode, await DescribeResponseAsync(projectsPage));
        using var reloadedPage = await client.GetAsync("/admin/groups");
        Assert.True(reloadedPage.IsSuccessStatusCode, await DescribeResponseAsync(reloadedPage));
        var document = parser.ParseDocument(await reloadedPage.Content.ReadAsStringAsync());
        var logoutToken = document.QuerySelector("form[action='/auth/logout'] input[name='__RequestVerificationToken']")?.GetAttribute("value");
        Assert.False(string.IsNullOrWhiteSpace(logoutToken));

        using var logoutContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["returnUrl"] = returnUrl,
            ["__RequestVerificationToken"] = logoutToken!
        });
        using var logoutResponse = await client.PostAsync("/auth/logout", logoutContent);
        Assert.Equal(System.Net.HttpStatusCode.Found, logoutResponse.StatusCode);
        Assert.Equal(expectedLocation, logoutResponse.Headers.Location?.ToString());

        using var signedOutPage = await client.GetAsync("/");
        var signedOutDocument = parser.ParseDocument(await signedOutPage.Content.ReadAsStringAsync());
        Assert.NotNull(signedOutDocument.QuerySelector("form[action='/auth/local-login']"));
    }

    [Fact]
    public async Task HealthEndpoint_ReturnsOk()
    {
        await using var factory = new SecureJournalWebAppFactory();
        using var client = factory.CreateSecureClient();

        using var response = await client.GetAsync("/health");
        var details = await DescribeResponseAsync(response);

        Assert.True(response.IsSuccessStatusCode, details);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task CSRF_LocalLogin_RejectsMissingAntiforgeryToken()
    {
        await using var factory = new SecureJournalWebAppFactory();
        using var client = factory.CreateSecureClient();
        const string successProbe = "/csrf-login-success-probe";
        const string failureProbe = "/csrf-login-failure-probe";

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "admin",
            ["password"] = "AdminPass123!",
            ["returnUrl"] = successProbe,
            ["failurePath"] = failureProbe
        });

        using var response = await client.PostAsync("/auth/local-login", content);

        var details = await DescribeResponseAsync(response);
        Assert.False(response.IsSuccessStatusCode, details);
        Assert.True(
            response.StatusCode is System.Net.HttpStatusCode.BadRequest
                or System.Net.HttpStatusCode.InternalServerError
                or System.Net.HttpStatusCode.Found,
            details);

        var location = response.Headers.Location?.ToString() ?? string.Empty;
        Assert.DoesNotContain(successProbe, location, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(failureProbe, location, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CSRF_Logout_IsPostOnly_AndRejectsMissingAntiforgeryToken()
    {
        await using var factory = new SecureJournalWebAppFactory();
        using var client = factory.CreateSecureClient();
        const string getProbe = "/csrf-logout-get-probe";
        const string postProbe = "/csrf-logout-post-probe";

        using var getResponse = await client.GetAsync($"/auth/logout?returnUrl={Uri.EscapeDataString(getProbe)}");
        var getDetails = await DescribeResponseAsync(getResponse);
        Assert.False(getResponse.IsSuccessStatusCode, getDetails);
        Assert.True(
            getResponse.StatusCode is System.Net.HttpStatusCode.NotFound
                or System.Net.HttpStatusCode.MethodNotAllowed
                or System.Net.HttpStatusCode.Found,
            getDetails);
        var getLocation = getResponse.Headers.Location?.ToString() ?? string.Empty;
        Assert.DoesNotContain(getProbe, getLocation, StringComparison.OrdinalIgnoreCase);

        using var postContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["returnUrl"] = postProbe
        });
        using var postResponse = await client.PostAsync("/auth/logout", postContent);
        var postDetails = await DescribeResponseAsync(postResponse);

        Assert.False(postResponse.IsSuccessStatusCode, postDetails);
        Assert.True(
            postResponse.StatusCode is System.Net.HttpStatusCode.BadRequest
                or System.Net.HttpStatusCode.InternalServerError
                or System.Net.HttpStatusCode.Found,
            postDetails);
        var postLocation = postResponse.Headers.Location?.ToString() ?? string.Empty;
        Assert.DoesNotContain(postProbe, postLocation, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class SecureJournalWebAppFactory : WebApplicationFactory<global::Program>, IAsyncDisposable
    {
        private readonly string _appDbPath;
        private readonly string _identityDbPath;
        private readonly string _dbDirectory;
        private readonly Dictionary<string, string?> _previousEnvironmentValues = new(StringComparer.Ordinal);

        public SecureJournalWebAppFactory(bool postQuantum = false)
        {
            var repoRoot = FindRepoRoot(AppContext.BaseDirectory);
            _dbDirectory = Path.Combine(repoRoot, ".artifacts", "tests", "web-int", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_dbDirectory);
            _appDbPath = Path.Combine(_dbDirectory, "securejournal.test.db");
            _identityDbPath = Path.Combine(_dbDirectory, "securejournal.identity.test.db");

            SetEnvironmentOverride("ASPNETCORE_ENVIRONMENT", "Production");
            SetEnvironmentOverride("ConnectionStrings__SecureJournalSqlite", $"Data Source={_appDbPath}");
            SetEnvironmentOverride("ConnectionStrings__SecureJournalIdentitySqlite", $"Data Source={_identityDbPath}");
            SetEnvironmentOverride("Persistence__Provider", "Sqlite");
            SetEnvironmentOverride("Persistence__EnableProductionAppDatabase", "true");
            SetEnvironmentOverride("Persistence__EnableProductionIdentityDatabase", "true");
            SetEnvironmentOverride("Persistence__AutoMigrateOnStartup", "false");
            SetEnvironmentOverride("Authentication__EnableLocalLogin", "true");
            SetEnvironmentOverride("Authentication__EnableAspNetIdentity", "true");
            SetEnvironmentOverride("Authentication__EnableOidc", "false");
            SetEnvironmentOverride("Security__JournalEncryptionKey", "tests-journal-key");
            var path = Path.Combine(_dbDirectory, "test-mlkem.key");
            if (postQuantum)
                File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(64));
            SetEnvironmentOverride("Security__PostQuantum__Enabled", postQuantum.ToString());
            SetEnvironmentOverride("Security__PostQuantum__PrivateSeedPath", postQuantum ? path : null);
            SetEnvironmentOverride("BootstrapAdmin__Username", "admin");
            SetEnvironmentOverride("BootstrapAdmin__DisplayName", "Startup Admin");
            SetEnvironmentOverride("BootstrapAdmin__Password", "AdminPass123!");
            SetEnvironmentOverride("BootstrapAdmin__SyncPasswordOnStartup", "true");
        }

        public HttpClient CreateSecureClient()
            => CreateClient(new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                BaseAddress = new Uri("https://localhost")
            });

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment(Environments.Production);
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.Sources.Clear();
                config.AddEnvironmentVariables();
            });
        }

        public new async ValueTask DisposeAsync()
        {
            await base.DisposeAsync();
            try
            {
                if (Directory.Exists(_dbDirectory))
                {
                    Directory.Delete(_dbDirectory, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup for test temp data.
            }

            foreach (var pair in _previousEnvironmentValues)
            {
                Environment.SetEnvironmentVariable(pair.Key, pair.Value);
            }
        }

        private void SetEnvironmentOverride(string key, string? value)
        {
            if (!_previousEnvironmentValues.ContainsKey(key))
            {
                _previousEnvironmentValues[key] = Environment.GetEnvironmentVariable(key);
            }

            Environment.SetEnvironmentVariable(key, value);
        }

        private static string FindRepoRoot(string startDirectory)
        {
            var directory = new DirectoryInfo(startDirectory);
            while (directory is not null)
            {
                if (File.Exists(Path.Combine(directory.FullName, "SecureJournal.slnx")))
                {
                    return directory.FullName;
                }

                directory = directory.Parent;
            }

            throw new InvalidOperationException("Could not locate repository root.");
        }
    }

    private static async Task<string> DescribeResponseAsync(HttpResponseMessage response)
    {
        var body = string.Empty;
        try
        {
            body = await response.Content.ReadAsStringAsync();
        }
        catch
        {
            // Best effort for diagnostics.
        }

        if (body.Length > 300)
        {
            body = body[..300];
        }

        return $"Status={(int)response.StatusCode} {response.StatusCode}; Location={response.Headers.Location}; Body={body}";
    }
}
