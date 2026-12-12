using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using SecureJournal.Web.Infrastructure.Identity;
using SecureJournal.Core.Application;
using SecureJournal.Core.Domain;
using SecureJournal.Core.Security;
using SecureJournal.Web.Services;
using Xunit;

namespace SecureJournal.Tests;

public sealed class SecureJournalAppServiceTests
{
    [Fact]
    public void JournalCreation_DoesNotCopyEncryptedContentIntoPlaintextAuditDetails()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();
        var project = ctx.App.CreateProject(new CreateProjectRequest { Name = "Confidential project" });
        var entry = ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = project.ProjectId,
            Subject = "Confidential subject",
            Description = "Confidential description",
            Notes = "Confidential notes"
        });

        var audit = Assert.Single(ctx.App.SearchAuditLogs(new AuditSearchFilter
        {
            ProjectId = project.ProjectId,
            Action = AuditActionType.Create,
            EntityType = AuditEntityType.JournalEntry
        }));
        Assert.Equal(entry.RecordId.ToString(), audit.EntityId);
        Assert.DoesNotContain(entry.Subject, audit.Details, StringComparison.Ordinal);
        Assert.DoesNotContain(entry.Description, audit.Details, StringComparison.Ordinal);
        Assert.DoesNotContain(entry.Notes, audit.Details, StringComparison.Ordinal);
        Assert.Equal(entry.Subject, audit.RelatedJournalEntry?.Subject);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CachedIdentitySession_CannotReadOrMutateAfterRevocationOrExpiry(bool expire)
    {
        var dbPath = BuildUniqueDatabasePath("cached-identity-session");
        try
        {
            var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
            {
                new Claim(ClaimTypes.Name, "admin"),
                new Claim(ClaimTypes.Role, nameof(AppRole.Administrator))
            }, "Identity.Application"));
            var tickets = new InMemoryAuthenticationTicketStore();
            var ticket = new AuthenticationTicket(principal, new AuthenticationProperties
            {
                ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1)
            }, "Identity.Application");
            var sessionId = await tickets.StoreAsync(ticket);
            var configuration = BuildConfiguration(dbPath, enableAspNetIdentity: true, enableOidc: false);
            var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = principal } };
            var app = CreateService(configuration, new SqlitePrototypeStore(configuration), new PrototypeSharedState(),
                NullLogger<SecureJournalAppService>.Instance, accessor, authenticationTickets: tickets);

            Assert.Equal(AppRole.Administrator, (await app.GetCurrentUserAsync()).Role);
            Assert.True(app.HasCurrentUser());
            var project = app.CreateProject(new CreateProjectRequest { Name = "Session protected files" });
            var entry = app.CreateJournalEntry(new CreateJournalEntryRequest
            {
                ProjectId = project.ProjectId, Subject = "Protected file", Description = "Session required",
                Attachments = new[] { new JournalAttachmentUpload { FileName = "protected.txt", Content = new byte[] { 1 } } }
            });
            var attachmentId = Assert.Single(entry.Attachments).AttachmentId;

            if (expire)
            {
                ticket.Properties.ExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(-1);
                await tickets.RenewAsync(sessionId, ticket);
            }
            else
            {
                await tickets.RemoveAsync(sessionId);
            }

            // The same service models an already-open Blazor circuit whose
            // principal and cached application user survive an HTTP logout.
            Assert.False(app.HasCurrentUser());
            Assert.False(await app.HasCurrentUserAsync());
            Assert.Throws<UnauthorizedAccessException>(() => app.GetJournalEntries());
            Assert.Throws<UnauthorizedAccessException>(() => app.GetJournalAttachments(entry.RecordId));
            Assert.Throws<UnauthorizedAccessException>(() => app.DownloadJournalAttachment(attachmentId));
            Assert.Throws<UnauthorizedAccessException>(() => app.CreateProject(new CreateProjectRequest { Name = "Forbidden" }));
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => app.GetCurrentUserAsync());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void LocalPrincipal_StaleAdministratorClaim_CannotRestoreRevokedRole()
    {
        var dbPath = BuildUniqueDatabasePath("local-stale-role");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                var target = seed.App.CreateUser(new CreateUserRequest
                {
                    Username = "demoted-admin",
                    DisplayName = "Former Administrator",
                    Role = AppRole.Administrator,
                    IsLocalAccount = true,
                    LocalPassword = "DemotedPass123!"
                });
                seed.App.AddUserToRole(new UserRoleMembershipRequest { UserId = target.UserId, Role = AppRole.ProjectUser });
                seed.App.RemoveUserFromRole(new UserRoleMembershipRequest { UserId = target.UserId, Role = AppRole.Administrator });
            }

            var stalePrincipal = new ClaimsPrincipal(new ClaimsIdentity(new[]
            {
                new Claim(ClaimTypes.Name, "demoted-admin"),
                new Claim(ClaimTypes.Role, nameof(AppRole.Administrator))
            }, "Identity.Application"));
            var app = CreateOidcService(dbPath, stalePrincipal);

            Assert.Equal(AppRole.ProjectUser, app.GetCurrentUser().Role);
            Assert.Throws<UnauthorizedAccessException>(() => app.CreateProject(new CreateProjectRequest { Name = "Forbidden" }));
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void BootstrapState_StartsUnauthenticated_AndAdminCanLogin()
    {
        using var ctx = TestAppContext.Create();

        Assert.False(ctx.App.HasCurrentUser());
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.GetCurrentUser());

        var users = ctx.App.GetAvailableUsers();
        Assert.Single(users);
        Assert.Equal("admin", users[0].Username);

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);
        Assert.True(ctx.App.HasCurrentUser());

        var current = ctx.App.GetCurrentUser();
        Assert.Equal("admin", current.Username);
        Assert.Equal(AppRole.Administrator, current.Role);

        var dashboard = ctx.App.GetDashboardSummary();
        Assert.Equal(1, dashboard.Users);
        Assert.Equal(0, dashboard.TotalProjects);
        Assert.Equal(0, dashboard.Groups);
        Assert.True(dashboard.AuditEventsVisible >= 1);
    }

    [Fact]
    public void ProductionEnvironment_MissingBootstrapPassword_FailsFast()
    {
        var dbPath = BuildUniqueDatabasePath("prod-bootstrap-missing-password");
        try
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:SecureJournalSqlite"] = $"Data Source={dbPath}",
                    ["Security:JournalEncryptionKey"] = "tests-journal-key",
                    ["Security:LocalPasswordMinLength"] = "8",
                    ["BootstrapAdmin:Username"] = "admin",
                    ["BootstrapAdmin:DisplayName"] = "Startup Admin",
                    ["ASPNETCORE_ENVIRONMENT"] = "Production"
                })
                .Build();

            Assert.Throws<InvalidOperationException>(() =>
                CreateService(
                    configuration,
                    new SqlitePrototypeStore(configuration),
                    new PrototypeSharedState(),
                    NullLogger<SecureJournalAppService>.Instance));
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void ProductionEnvironment_DefaultBootstrapPassword_FailsFast()
    {
        var dbPath = BuildUniqueDatabasePath("prod-bootstrap-default-password");
        try
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:SecureJournalSqlite"] = $"Data Source={dbPath}",
                    ["Security:JournalEncryptionKey"] = "tests-journal-key",
                    ["Security:LocalPasswordMinLength"] = "8",
                    ["BootstrapAdmin:Username"] = "admin",
                    ["BootstrapAdmin:DisplayName"] = "Startup Admin",
                    ["BootstrapAdmin:Password"] = "ChangeMe123!",
                    ["ASPNETCORE_ENVIRONMENT"] = "Production"
                })
                .Build();

            Assert.Throws<InvalidOperationException>(() =>
                CreateService(
                    configuration,
                    new SqlitePrototypeStore(configuration),
                    new PrototypeSharedState(),
                    NullLogger<SecureJournalAppService>.Instance));
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void AdminCanCreateUsersProjectsGroupsAndAssignments_AndProjectUserGetsAccess()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var project = ctx.App.CreateProject(new CreateProjectRequest
        {
            Code = "PRJ1",
            Name = "Project One",
            Description = "Test project"
        });

        var group = ctx.App.CreateGroup(new CreateGroupRequest
        {
            Name = "Ops Team"
        });

        var projectUser = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "alice",
            DisplayName = "Alice Project",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "AlicePass123!"
        });

        Assert.True(ctx.App.AssignUserToGroup(new AssignUserToGroupRequest
        {
            UserId = projectUser.UserId,
            GroupId = group.GroupId
        }));
        Assert.False(ctx.App.AssignUserToGroup(new AssignUserToGroupRequest
        {
            UserId = projectUser.UserId,
            GroupId = group.GroupId
        }));

        Assert.True(ctx.App.AssignGroupToProject(new AssignGroupToProjectRequest
        {
            GroupId = group.GroupId,
            ProjectId = project.ProjectId
        }));
        Assert.False(ctx.App.AssignGroupToProject(new AssignGroupToProjectRequest
        {
            GroupId = group.GroupId,
            ProjectId = project.ProjectId
        }));

        var adminUsers = ctx.App.GetUsers();
        Assert.Contains(adminUsers, u => u.Username == "alice" && u.Groups.Contains("Ops Team"));

        var adminGroups = ctx.App.GetGroups();
        Assert.Contains(adminGroups, g => g.Name == "Ops Team" && g.Members.Contains("Alice Project") && g.ProjectCodes.Contains("PRJ1"));

        var adminProjects = ctx.App.GetProjects();
        Assert.Contains(adminProjects, p => p.ProjectId == project.ProjectId && p.AssignedGroups.Contains("Ops Team"));

        var login = ctx.App.TryLocalLogin("alice", "AlicePass123!");
        Assert.True(login.Success);
        Assert.Equal("alice", ctx.App.GetCurrentUser().Username);

        var projectUserProjects = ctx.App.GetProjects();
        Assert.Single(projectUserProjects);
        Assert.Equal("PRJ1", projectUserProjects[0].Code);
        Assert.True(projectUserProjects[0].HasAccessForCurrentUser);

        Assert.Empty(ctx.App.GetUsers());
        Assert.Empty(ctx.App.GetGroups());

        var allUsers = ctx.App.GetAvailableUsers();
        Assert.Equal(2, allUsers.Count);

        ctx.App.SetCurrentUser(allUsers.Single(u => u.Username == "admin").UserId);
        Assert.Equal("admin", ctx.App.GetCurrentUser().Username);

        var dashboard = ctx.App.GetDashboardSummary();
        Assert.Equal(2, dashboard.Users);
        Assert.Equal(1, dashboard.TotalProjects);
        Assert.Equal(1, dashboard.Groups);
    }

    [Fact]
    public void AdminCanManageUserRoles_AndRemoveUserFromGroup()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var group = ctx.App.CreateGroup(new CreateGroupRequest
        {
            Name = "Role Ops"
        });

        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "roleuser",
            DisplayName = "Role User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "RoleUser123!"
        });

        Assert.True(ctx.App.AssignUserToGroup(new AssignUserToGroupRequest
        {
            UserId = user.UserId,
            GroupId = group.GroupId
        }));

        Assert.True(ctx.App.AddUserToRole(new UserRoleMembershipRequest
        {
            UserId = user.UserId,
            Role = AppRole.Auditor
        }));
        Assert.False(ctx.App.AddUserToRole(new UserRoleMembershipRequest
        {
            UserId = user.UserId,
            Role = AppRole.Auditor
        }));

        var usersAfterAdd = ctx.App.GetUsers();
        Assert.Contains(usersAfterAdd, u => u.UserId == user.UserId && u.Roles.Contains(AppRole.Auditor));

        Assert.True(ctx.App.RemoveUserFromRole(new UserRoleMembershipRequest
        {
            UserId = user.UserId,
            Role = AppRole.Auditor
        }));
        Assert.False(ctx.App.RemoveUserFromRole(new UserRoleMembershipRequest
        {
            UserId = user.UserId,
            Role = AppRole.Auditor
        }));

        var usersAfterRemoveRole = ctx.App.GetUsers();
        Assert.Contains(usersAfterRemoveRole, u => u.UserId == user.UserId && u.Roles.Contains(AppRole.ProjectUser) && !u.Roles.Contains(AppRole.Auditor));

        Assert.True(ctx.App.RemoveUserFromGroup(new AssignUserToGroupRequest
        {
            UserId = user.UserId,
            GroupId = group.GroupId
        }));
        Assert.False(ctx.App.RemoveUserFromGroup(new AssignUserToGroupRequest
        {
            UserId = user.UserId,
            GroupId = group.GroupId
        }));

        var usersAfterGroupRemoval = ctx.App.GetUsers();
        Assert.Contains(usersAfterGroupRemoval, u => u.UserId == user.UserId && !u.Groups.Contains(group.Name));
    }

    [Fact]
    public void AdminCanDisableUser_AndDisabledUserCannotSignIn()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "disableduser",
            DisplayName = "Disabled User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "Disabled123!"
        });

        Assert.True(ctx.App.DisableUser(user.UserId));
        Assert.False(ctx.App.DisableUser(user.UserId));

        var users = ctx.App.GetUsers();
        Assert.Contains(users, u => u.UserId == user.UserId && u.IsDisabled);

        var login = ctx.App.TryLocalLogin("disableduser", "Disabled123!");
        Assert.False(login.Success);

        Assert.True(ctx.App.EnableUser(user.UserId));
        Assert.False(ctx.App.EnableUser(user.UserId));

        var usersAfterEnable = ctx.App.GetUsers();
        Assert.Contains(usersAfterEnable, u => u.UserId == user.UserId && !u.IsDisabled);

        var loginAfterEnable = ctx.App.TryLocalLogin("disableduser", "Disabled123!");
        Assert.True(loginAfterEnable.Success);
    }

    [Fact]
    public async Task AdminCanManageUserState_WithAsyncApis()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "async-state-user",
            DisplayName = "Async State User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "AsyncState123!"
        });

        Assert.True(await ctx.App.DisableUserAsync(user.UserId));
        Assert.False(await ctx.App.DisableUserAsync(user.UserId));

        Assert.True(await ctx.App.EnableUserAsync(user.UserId));
        Assert.False(await ctx.App.EnableUserAsync(user.UserId));

        Assert.True(await ctx.App.DeleteUserAsync(user.UserId));
    }

    [Fact]
    public void AdminCanDeleteUser_AndDeletedUserCannotSignIn()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "deleteuser",
            DisplayName = "Delete User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "Delete123!"
        });

        Assert.True(ctx.App.DeleteUser(user.UserId));
        Assert.DoesNotContain(ctx.App.GetUsers(), u => u.UserId == user.UserId);

        var login = ctx.App.TryLocalLogin("deleteuser", "Delete123!");
        Assert.False(login.Success);
    }

    [Fact]
    public void ProjectCode_IsAutoGenerated_WhenNotProvided()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var p1 = ctx.App.CreateProject(new CreateProjectRequest
        {
            Name = "Auto One",
            Description = "No code provided"
        });
        var p2 = ctx.App.CreateProject(new CreateProjectRequest
        {
            Name = "Auto Two",
            Description = "No code provided"
        });

        Assert.Equal("PRJ0001", p1.Code);
        Assert.Equal("PRJ0002", p2.Code);
        Assert.NotEqual(p1.Code, p2.Code);
    }

    [Fact]
    public void SeparateServiceScopes_KeepIndependentCurrentUsers()
    {
        var repoRoot = FindRepoRoot(AppContext.BaseDirectory);
        var dbPath = Path.Combine(repoRoot, ".artifacts", "tests", $"securejournal-session-{Guid.NewGuid():N}.db");
        Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);

        try
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:SecureJournalSqlite"] = $"Data Source={dbPath}",
                    ["Security:JournalEncryptionKey"] = "tests-journal-key",
                    ["Security:LocalPasswordMinLength"] = "8",
                    ["BootstrapAdmin:Username"] = "admin",
                    ["BootstrapAdmin:DisplayName"] = "Startup Admin",
                    ["BootstrapAdmin:Password"] = "AdminPass123!"
                })
                .Build();

            var shared = new PrototypeSharedState();
            var sqlite = new SqlitePrototypeStore(configuration);
            var checksum = new Sha256ChecksumService();
            var journalEncryptor = new JournalFieldEncryptor(EncryptionKeyParser.GetKeyBytes(configuration["Security:JournalEncryptionKey"], "journal"));
            var auditEncryptor = new PlaintextAuditFieldEncryptor();
            var logger = NullLogger<SecureJournalAppService>.Instance;

            var appA = CreateService(configuration, sqlite, shared, logger);
            var appB = CreateService(configuration, sqlite, shared, logger);

            Assert.False(appA.HasCurrentUser());
            Assert.False(appB.HasCurrentUser());

            Assert.True(appA.TryLocalLogin("admin", "AdminPass123!").Success);
            Assert.True(appA.HasCurrentUser());
            Assert.False(appB.HasCurrentUser());

            var bob = appA.CreateUser(new CreateUserRequest
            {
                Username = "bobscope",
                DisplayName = "Bob Scope",
                Role = AppRole.ProjectUser,
                IsLocalAccount = true,
                LocalPassword = "BobScope123!"
            });

            Assert.True(appB.TryLocalLogin("bobscope", "BobScope123!").Success);
            Assert.Equal("admin", appA.GetCurrentUser().Username);
            Assert.Equal(bob.Username, appB.GetCurrentUser().Username);
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void SessionCookieToken_RestoresScopedUser_AndExpiredTokenIsRejected()
    {
        var repoRoot = FindRepoRoot(AppContext.BaseDirectory);
        var dbPath = Path.Combine(repoRoot, ".artifacts", "tests", $"securejournal-cookie-{Guid.NewGuid():N}.db");
        Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);

        try
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:SecureJournalSqlite"] = $"Data Source={dbPath}",
                    ["Security:JournalEncryptionKey"] = "tests-journal-key",
                    ["Security:LocalPasswordMinLength"] = "8",
                    ["Security:SessionCookieName"] = "SecureJournal.Session",
                    ["Security:SessionCookieHours"] = "8",
                    ["BootstrapAdmin:Username"] = "admin",
                    ["BootstrapAdmin:DisplayName"] = "Startup Admin",
                    ["BootstrapAdmin:Password"] = "AdminPass123!"
                })
                .Build();

            var shared = new PrototypeSharedState();
            var sqlite = new SqlitePrototypeStore(configuration);
            var logger = NullLogger<SecureJournalAppService>.Instance;
            var sessions = new PrototypeSessionRegistry();

            var loginService = CreateService(configuration, sqlite, shared, logger);

            Assert.True(loginService.TryLocalLogin("admin", "AdminPass123!").Success);
            var adminId = loginService.GetCurrentUser().UserId;

            var validToken = sessions.CreateSession(adminId, TimeSpan.FromHours(8));
            var expiredToken = sessions.CreateSession(adminId, TimeSpan.FromSeconds(-1));

            var accessorValid = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
            accessorValid.HttpContext.Request.Headers.Cookie = $"SecureJournal.Session={validToken}";

            var restoredService = CreateService(configuration, sqlite, shared, logger, accessorValid, sessions);

            Assert.True(restoredService.HasCurrentUser());
            Assert.Equal("admin", restoredService.GetCurrentUser().Username);

            var accessorExpired = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
            accessorExpired.HttpContext.Request.Headers.Cookie = $"SecureJournal.Session={expiredToken}";

            var expiredService = CreateService(configuration, sqlite, shared, logger, accessorExpired, sessions);

            Assert.False(expiredService.HasCurrentUser());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void SessionRegistry_GeneratesStrongHexSessionTokens()
    {
        var sessions = new PrototypeSessionRegistry();

        var tokenA = sessions.CreateSession(Guid.NewGuid(), TimeSpan.FromMinutes(30));
        var tokenB = sessions.CreateSession(Guid.NewGuid(), TimeSpan.FromMinutes(30));

        Assert.Equal(64, tokenA.Length);
        Assert.Equal(64, tokenB.Length);
        Assert.NotEqual(tokenA, tokenB);
        Assert.All(tokenA, c => Assert.True(Uri.IsHexDigit(c)));
        Assert.All(tokenB, c => Assert.True(Uri.IsHexDigit(c)));
    }

    [Fact]
    public void LocalPasswordChange_RequiresCurrentPassword_AndUpdatesLogin()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "bob",
            DisplayName = "Bob User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "OldPass123!"
        });

        var login = ctx.App.TryLocalLogin(user.Username, "OldPass123!");
        Assert.True(login.Success);

        var wrongCurrent = ctx.App.ChangeCurrentUserPassword(new ChangePasswordRequest
        {
            CurrentPassword = "wrong",
            NewPassword = "NewPass123!"
        });
        Assert.False(wrongCurrent.Success);

        var samePassword = ctx.App.ChangeCurrentUserPassword(new ChangePasswordRequest
        {
            CurrentPassword = "OldPass123!",
            NewPassword = "OldPass123!"
        });
        Assert.False(samePassword.Success);

        var changed = ctx.App.ChangeCurrentUserPassword(new ChangePasswordRequest
        {
            CurrentPassword = "OldPass123!",
            NewPassword = "NewPass123!"
        });
        Assert.True(changed.Success);

        ctx.App.TryLocalLogin("admin", "AdminPass123!");

        var oldLogin = ctx.App.TryLocalLogin("bob", "OldPass123!");
        Assert.False(oldLogin.Success);

        var newLogin = ctx.App.TryLocalLogin("bob", "NewPass123!");
        Assert.True(newLogin.Success);
    }

    [Fact]
    public void JournalLifecycle_AccessControlAndSoftDelete_Work()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();
        var setup = ctx.CreateProjectUserWithAccess("charlie", "Charlie User", "PRJ2", "Project Two", "Team Charlie", "CharliePass123!");
        var auditor = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "auditor1",
            DisplayName = "Auditor One",
            Role = AppRole.Auditor,
            IsLocalAccount = true,
            LocalPassword = "AuditPass123!"
        });

        Assert.True(ctx.App.TryLocalLogin("charlie", "CharliePass123!").Success);

        var entry = ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Subsystem restart",
            Description = "Service restarted after configuration update.",
            Notes = "Observed during maintenance window."
        });

        var visibleToProjectUser = ctx.App.GetJournalEntries(setup.Project.ProjectId);
        Assert.Single(visibleToProjectUser);
        Assert.Equal(entry.RecordId, visibleToProjectUser[0].RecordId);

        Assert.False(ctx.App.SoftDeleteJournalEntry(Guid.NewGuid()));
        Assert.True(ctx.App.SoftDeleteJournalEntry(entry.RecordId, "Cleanup duplicate"));
        Assert.False(ctx.App.SoftDeleteJournalEntry(entry.RecordId, "Again"));

        Assert.Empty(ctx.App.GetJournalEntries(setup.Project.ProjectId));
        Assert.Empty(ctx.App.GetJournalEntries(setup.Project.ProjectId, includeSoftDeleted: true));

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);
        var adminVisible = ctx.App.GetJournalEntries(setup.Project.ProjectId, includeSoftDeleted: true);
        Assert.Single(adminVisible);
        Assert.True(adminVisible[0].IsSoftDeleted);
        Assert.Equal("Cleanup duplicate", adminVisible[0].DeleteReason);
        Assert.True(ctx.App.RestoreJournalEntry(entry.RecordId));
        Assert.False(ctx.App.RestoreJournalEntry(entry.RecordId));
        Assert.Single(ctx.App.GetJournalEntries(setup.Project.ProjectId));

        Assert.True(ctx.App.TryLocalLogin("auditor1", "AuditPass123!").Success);
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.GetJournalEntries(setup.Project.ProjectId));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Denied",
            Description = "Auditor should not create journal entries"
        }));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.RestoreJournalEntry(entry.RecordId));
    }

    [Fact]
    public void AuditSearchAndExports_RespectRoles()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();
        var setup = ctx.CreateProjectUserWithAccess("dana", "Dana User", "PRJ3", "Project Three", "Team Dana", "DanaPass123!");
        var auditor = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "auditor2",
            DisplayName = "Auditor Two",
            Role = AppRole.Auditor,
            IsLocalAccount = true,
            LocalPassword = "AuditPass456!"
        });

        Assert.True(ctx.App.TryLocalLogin("dana", "DanaPass123!").Success);
        var created = ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Patch install",
            Description = "Patched the environment.",
            Notes = ""
        });

        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.SearchAuditLogs(new AuditSearchFilter()));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.ExportAuditLogs(new AuditExportRequest { Format = ExportFormat.Json }));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.ExportJournalEntries(new JournalExportRequest { Format = ExportFormat.Json }));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.ValidateAuditLogChecksum(Guid.NewGuid()));

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);

        var auditRows = ctx.App.SearchAuditLogs(new AuditSearchFilter
        {
            ProjectId = setup.Project.ProjectId
        });
        Assert.NotEmpty(auditRows);
        Assert.Contains(auditRows, a => a.ProjectId == setup.Project.ProjectId);
        Assert.Contains(auditRows, a => a.RelatedJournalEntry is not null && a.RelatedJournalEntry.Subject == "Patch install");
        var validatedByAdmin = ctx.App.ValidateAuditLogChecksum(auditRows[0].AuditId);
        Assert.True(validatedByAdmin.IsValid);

        var journalExport = ctx.App.ExportJournalEntries(new JournalExportRequest
        {
            Format = ExportFormat.Csv,
            Filter = new JournalExportFilter
            {
                ProjectId = setup.Project.ProjectId,
                IncludeSoftDeleted = true
            }
        });
        Assert.Equal("text/csv", journalExport.ContentType);
        Assert.True(journalExport.RowCount >= 1);
        Assert.Contains("Patch install", journalExport.ContentText);

        Assert.True(ctx.App.TryLocalLogin("auditor2", "AuditPass456!").Success);
        var auditExport = ctx.App.ExportAuditLogs(new AuditExportRequest
        {
            Format = ExportFormat.Json,
            Filter = new AuditSearchFilter
            {
                ProjectId = setup.Project.ProjectId
            }
        });
        Assert.Equal("application/json", auditExport.ContentType);
        Assert.True(auditExport.RowCount >= 1);
        Assert.Contains("rows", auditExport.ContentText, StringComparison.OrdinalIgnoreCase);

        var auditRowsForAuditor = ctx.App.SearchAuditLogs(new AuditSearchFilter
        {
            ProjectId = setup.Project.ProjectId
        });
        var validatedByAuditor = ctx.App.ValidateAuditLogChecksum(auditRowsForAuditor[0].AuditId);
        Assert.True(validatedByAuditor.IsValid);
    }

    [Fact]
    public void StatePersistsAcrossServiceInstances()
    {
        using var ctx = TestAppContext.Create(deleteOnDispose: false);
        ctx.LoginAsAdmin();
        var setup = ctx.CreateProjectUserWithAccess("erin", "Erin User", "PRJ4", "Project Four", "Team Erin", "ErinPass123!");

        Assert.True(ctx.App.TryLocalLogin("erin", "ErinPass123!").Success);
        var entry = ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Persistence check",
            Description = "Entry should persist across service instances.",
        });

        var dbPath = ctx.DatabasePath;
        ctx.Dispose();

        using var ctx2 = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: true);
        Assert.True(ctx2.App.TryLocalLogin("erin", "ErinPass123!").Success);

        var projects = ctx2.App.GetProjects();
        Assert.Contains(projects, p => p.Code == "PRJ4");

        var entries = ctx2.App.GetJournalEntries(setup.Project.ProjectId);
        Assert.Contains(entries, e => e.RecordId == entry.RecordId);

        Assert.True(ctx2.App.TryLocalLogin("admin", "AdminPass123!").Success);
        var groups = ctx2.App.GetGroups();
        Assert.Contains(groups, g => g.Name == "Team Erin" && g.ProjectCodes.Contains("PRJ4"));
    }

    [Fact]
    public void LogoutAndAdminPasswordReset_WithPasswordPolicy_Work()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var created = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "frank",
            DisplayName = "Frank User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "FrankPass123!"
        });

        var weakCreate = Assert.Throws<InvalidOperationException>(() => ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "weakuser",
            DisplayName = "Weak User",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "short"
        }));
        Assert.Contains("at least", weakCreate.Message, StringComparison.OrdinalIgnoreCase);

        var noSpecialCreate = Assert.Throws<InvalidOperationException>(() => ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "nospecial",
            DisplayName = "No Special",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "NoSpecial123"
        }));
        Assert.Contains("special character", noSpecialCreate.Message, StringComparison.OrdinalIgnoreCase);

        var weakReset = Assert.Throws<InvalidOperationException>(() => ctx.App.ResetLocalUserPassword(new AdminResetPasswordRequest
        {
            UserId = created.UserId,
            NewPassword = "short"
        }));
        Assert.Contains("at least", weakReset.Message, StringComparison.OrdinalIgnoreCase);

        var reset = ctx.App.ResetLocalUserPassword(new AdminResetPasswordRequest
        {
            UserId = created.UserId,
            NewPassword = "ResetPass123!"
        });
        Assert.True(reset.Success);

        ctx.App.LogoutCurrentUser();
        Assert.False(ctx.App.HasCurrentUser());
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.GetDashboardSummary());

        Assert.False(ctx.App.TryLocalLogin("frank", "FrankPass123!").Success);
        Assert.True(ctx.App.TryLocalLogin("frank", "ResetPass123!").Success);

        var weakChange = ctx.App.ChangeCurrentUserPassword(new ChangePasswordRequest
        {
            CurrentPassword = "ResetPass123!",
            NewPassword = "tiny"
        });
        Assert.False(weakChange.Success);
        Assert.Contains("at least", weakChange.Message, StringComparison.OrdinalIgnoreCase);

        var noDigitChange = ctx.App.ChangeCurrentUserPassword(new ChangePasswordRequest
        {
            CurrentPassword = "ResetPass123!",
            NewPassword = "NoDigitPass!"
        });
        Assert.False(noDigitChange.Success);
        Assert.Contains("digit", noDigitChange.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void OidcLogin_RejectsWhenIssuerOrSubjectMissing()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-missing-ids");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
            }

            var principal = CreateOidcPrincipal(
                username: "oidc-user",
                issuer: null,
                subject: "sub-123",
                role: AppRole.ProjectUser);

            var app = CreateOidcService(dbPath, principal);

            Assert.False(app.HasCurrentUser());
            Assert.Throws<UnauthorizedAccessException>(() => app.GetCurrentUser());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcLogin_RejectsUsernameCollisionWithLocalAccount()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-local-collision");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
            }

            var principal = CreateOidcPrincipal(
                username: "admin",
                issuer: "https://issuer.example",
                subject: "sub-admin-collision",
                role: AppRole.Administrator);

            var app = CreateOidcService(dbPath, principal);

            Assert.False(app.HasCurrentUser());
            Assert.Throws<UnauthorizedAccessException>(() => app.GetCurrentUser());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcLogin_RejectsWhenNoMappedRolePresent()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-no-role");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
            }

            var principal = CreateOidcPrincipal(
                username: "oidc-user",
                issuer: "https://issuer.example",
                subject: "sub-no-role",
                role: null);

            var app = CreateOidcService(dbPath, principal);

            Assert.False(app.HasCurrentUser());
            Assert.Throws<UnauthorizedAccessException>(() => app.GetCurrentUser());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcLogin_LegacyExternalUsernameOnlyUser_GetsLinkedToIssuerAndSubject()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-legacy-link");
        try
        {
            Guid legacyUserId;
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                var legacy = seed.App.CreateUser(new CreateUserRequest
                {
                    Username = "legacyext",
                    DisplayName = "Legacy External",
                    Role = AppRole.ProjectUser,
                    IsLocalAccount = false
                });
                legacyUserId = legacy.UserId;
            }

            const string issuer = "https://issuer.example";
            const string subject = "sub-legacy";
            var principal = CreateOidcPrincipal(
                username: "legacyext",
                issuer: issuer,
                subject: subject,
                role: AppRole.ProjectUser);

            var app = CreateOidcService(dbPath, principal);
            var current = app.GetCurrentUser();

            Assert.Equal(legacyUserId, current.UserId);

            var linked = ReadStoredUserExternalIdentity(dbPath, "legacyext");
            Assert.Equal(issuer, linked.ExternalIssuer);
            Assert.Equal(subject, linked.ExternalSubject);
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcLogin_BindsByIssuerAndSubject_NotUsername()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-bind-by-subject");
        try
        {
            Guid externalUserId;
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                var created = seed.App.CreateUser(new CreateUserRequest
                {
                    Username = "oidc-alice",
                    DisplayName = "OIDC Alice",
                    Role = AppRole.ProjectUser,
                    IsLocalAccount = false
                });
                externalUserId = created.UserId;
            }

            const string issuer = "https://issuer.example";
            const string subject = "sub-alice";

            var firstLogin = CreateOidcService(dbPath, CreateOidcPrincipal("oidc-alice", issuer, subject, AppRole.ProjectUser));
            var current = firstLogin.GetCurrentUser();
            Assert.Equal(externalUserId, current.UserId);

            var renamedLogin = CreateOidcService(dbPath, CreateOidcPrincipal("alice.renamed", issuer, subject, AppRole.ProjectUser));
            var renamedCurrent = renamedLogin.GetCurrentUser();

            Assert.Equal(externalUserId, renamedCurrent.UserId);
            Assert.Equal("oidc-alice", renamedCurrent.Username);
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcLogin_RejectsDifferentIssuerSubject_ForAlreadyLinkedExternalUsername()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-linked-mismatch");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                seed.App.CreateUser(new CreateUserRequest
                {
                    Username = "linkedext",
                    DisplayName = "Linked External",
                    Role = AppRole.ProjectUser,
                    IsLocalAccount = false
                });
            }

            var linkLogin = CreateOidcService(dbPath, CreateOidcPrincipal("linkedext", "https://issuer.example", "sub-1", AppRole.ProjectUser));
            Assert.Equal("linkedext", linkLogin.GetCurrentUser().Username);

            var mismatchLogin = CreateOidcService(dbPath, CreateOidcPrincipal("linkedext", "https://issuer.example", "sub-2", AppRole.ProjectUser));
            Assert.False(mismatchLogin.HasCurrentUser());
            Assert.Throws<UnauthorizedAccessException>(() => mismatchLogin.GetCurrentUser());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcLogin_PersistsExternalIdentityLink_AcrossServiceInstances()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-persist-link");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                seed.App.CreateUser(new CreateUserRequest
                {
                    Username = "persistext",
                    DisplayName = "Persist External",
                    Role = AppRole.ProjectUser,
                    IsLocalAccount = false
                });
            }

            const string issuer = "https://issuer.example";
            const string subject = "sub-persist";

            var first = CreateOidcService(dbPath, CreateOidcPrincipal("persistext", issuer, subject, AppRole.ProjectUser));
            Assert.Equal("persistext", first.GetCurrentUser().Username);

            var second = CreateOidcService(dbPath, CreateOidcPrincipal("persistext-renamed", issuer, subject, AppRole.ProjectUser));
            var current = second.GetCurrentUser();

            Assert.Equal("persistext", current.Username);
            var linked = ReadStoredUserExternalIdentity(dbPath, "persistext");
            Assert.Equal(issuer, linked.ExternalIssuer);
            Assert.Equal(subject, linked.ExternalSubject);
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void OidcDisabledUser_CannotSignIn()
    {
        var dbPath = BuildUniqueDatabasePath("oidc-disabled-user");
        try
        {
            Guid disabledUserId;
            const string issuer = "https://issuer.example";
            const string subject = "sub-disabled";

            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                var created = seed.App.CreateUser(new CreateUserRequest
                {
                    Username = "oidc-disabled",
                    DisplayName = "OIDC Disabled",
                    Role = AppRole.ProjectUser,
                    IsLocalAccount = false
                });
                disabledUserId = created.UserId;
            }

            var first = CreateOidcService(dbPath, CreateOidcPrincipal("oidc-disabled", issuer, subject, AppRole.ProjectUser));
            Assert.Equal("oidc-disabled", first.GetCurrentUser().Username);

            using (var admin = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                admin.LoginAsAdmin();
                Assert.True(admin.App.DisableUser(disabledUserId));
            }

            var second = CreateOidcService(dbPath, CreateOidcPrincipal("oidc-disabled", issuer, subject, AppRole.ProjectUser));
            Assert.False(second.HasCurrentUser());
            Assert.Throws<UnauthorizedAccessException>(() => second.GetCurrentUser());
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void SqliteStore_AddsExternalIdentityColumns_OnExistingDatabase()
    {
        var dbPath = BuildUniqueDatabasePath("sqlite-schema-upgrade");
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
            using (var connection = new SqliteConnection($"Data Source={dbPath}"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText =
                    """
                    CREATE TABLE app_users (
                        user_id TEXT PRIMARY KEY,
                        username TEXT NOT NULL UNIQUE,
                        display_name TEXT NOT NULL,
                        role INTEGER NOT NULL,
                        is_local_account INTEGER NOT NULL,
                        password_hash TEXT NULL
                    );
                    """;
                command.ExecuteNonQuery();
            }

            var config = BuildConfiguration(dbPath, enableAspNetIdentity: false, enableOidc: false);
            var store = new SqlitePrototypeStore(config);
            store.Initialize();

            using var verifyConnection = new SqliteConnection($"Data Source={dbPath}");
            verifyConnection.Open();
            using var pragma = verifyConnection.CreateCommand();
            pragma.CommandText = "PRAGMA table_info(app_users);";
            using var reader = pragma.ExecuteReader();

            var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            while (reader.Read())
            {
                columns.Add(reader.GetString(1));
            }

            Assert.Contains("external_issuer", columns);
            Assert.Contains("external_subject", columns);
            Assert.Contains("is_disabled", columns);
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void ProjectsQuery_SupportsMetadataFilterSortAndPaging()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        ctx.App.CreateProject(new CreateProjectRequest
        {
            Code = "PRJ-A",
            Name = "Alpha",
            Description = "Incident response operations",
            ProjectEmail = "zed.owner@example.com",
            ProjectPhone = "+46-111",
            ProjectOwner = "zowner",
            Department = "Security"
        });
        ctx.App.CreateProject(new CreateProjectRequest
        {
            Code = "PRJ-B",
            Name = "Beta",
            Description = "Routine maintenance",
            ProjectEmail = "anna.owner@example.com",
            ProjectPhone = "+46-222",
            ProjectOwner = "aowner",
            Department = "Operations"
        });
        ctx.App.CreateProject(new CreateProjectRequest
        {
            Code = "PRJ-C",
            Name = "Gamma",
            Description = "Another incident process",
            ProjectEmail = "mike.owner@example.com",
            ProjectPhone = "+46-333",
            ProjectOwner = "mowner",
            Department = "Risk"
        });

        var filtered = ctx.App.GetProjects(new ProjectListQuery
        {
            FilterText = "incident",
            Page = 1,
            PageSize = 30
        });
        Assert.Equal(2, filtered.TotalCount);
        Assert.All(filtered.Items, item => Assert.Contains("incident", item.Description, StringComparison.OrdinalIgnoreCase));

        var sorted = ctx.App.GetProjects(new ProjectListQuery
        {
            SortField = "projectOwner",
            SortDirection = SortDirection.Desc,
            Page = 1,
            PageSize = 1
        });
        Assert.Equal(3, sorted.TotalCount);
        Assert.Equal(3, sorted.TotalPages);
        Assert.Equal("zowner", sorted.Items[0].ProjectOwner);
        Assert.Equal("zed.owner@example.com", sorted.Items[0].ProjectEmail);
    }

    [Fact]
    public void MyProjects_ListsOnlyProjectsUserCanAccess()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var visibleProject = ctx.App.CreateProject(new CreateProjectRequest
        {
            Code = "PRJ-V",
            Name = "Visible Project",
            Description = "Should be visible"
        });
        var hiddenProject = ctx.App.CreateProject(new CreateProjectRequest
        {
            Code = "PRJ-H",
            Name = "Hidden Project",
            Description = "Should be hidden"
        });
        var group = ctx.App.CreateGroup(new CreateGroupRequest
        {
            Name = "Visible Group"
        });
        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "onlyvisible",
            DisplayName = "Only Visible",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "OnlyVisible123!"
        });

        Assert.True(ctx.App.AssignUserToGroup(new AssignUserToGroupRequest
        {
            UserId = user.UserId,
            GroupId = group.GroupId
        }));
        Assert.True(ctx.App.AssignGroupToProject(new AssignGroupToProjectRequest
        {
            GroupId = group.GroupId,
            ProjectId = visibleProject.ProjectId
        }));

        Assert.True(ctx.App.TryLocalLogin("onlyvisible", "OnlyVisible123!").Success);

        var projects = ctx.App.GetProjects();
        Assert.Single(projects);
        Assert.Equal(visibleProject.ProjectId, projects[0].ProjectId);
        Assert.True(projects[0].HasAccessForCurrentUser);

        var pagedProjects = ctx.App.GetProjects(new ProjectListQuery
        {
            Page = 1,
            PageSize = 20
        });
        Assert.Single(pagedProjects.Items);
        Assert.Equal(1, pagedProjects.TotalCount);
        Assert.Equal(visibleProject.ProjectId, pagedProjects.Items[0].ProjectId);
        Assert.DoesNotContain(projects, p => p.ProjectId == hiddenProject.ProjectId);
        Assert.DoesNotContain(pagedProjects.Items, p => p.ProjectId == hiddenProject.ProjectId);
    }

    [Fact]
    public void DisabledProject_BlocksProjectUserUntilReEnabled()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();
        var setup = ctx.CreateProjectUserWithAccess("enableduser", "Enabled User", "PRJ-E", "Enable Toggle", "Enable Group", "Enabled123!");

        Assert.True(ctx.App.TryLocalLogin("enableduser", "Enabled123!").Success);
        var created = ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Initial entry",
            Description = "Created before project disable."
        });

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);
        Assert.True(ctx.App.DisableProject(setup.Project.ProjectId));
        Assert.False(ctx.App.DisableProject(setup.Project.ProjectId));
        Assert.Single(ctx.App.GetJournalEntries(setup.Project.ProjectId));

        Assert.True(ctx.App.TryLocalLogin("enableduser", "Enabled123!").Success);
        Assert.Empty(ctx.App.GetProjects());
        Assert.Empty(ctx.App.GetProjects(new ProjectListQuery { Page = 1, PageSize = 20 }).Items);
        Assert.Empty(ctx.App.GetJournalEntries(setup.Project.ProjectId));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Denied while disabled",
            Description = "Should not be allowed"
        }));

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);
        Assert.True(ctx.App.EnableProject(setup.Project.ProjectId));
        Assert.False(ctx.App.EnableProject(setup.Project.ProjectId));

        Assert.True(ctx.App.TryLocalLogin("enableduser", "Enabled123!").Success);
        var visibleProjects = ctx.App.GetProjects();
        Assert.Single(visibleProjects);
        Assert.False(visibleProjects[0].IsDisabled);
        var visibleEntries = ctx.App.GetJournalEntries(setup.Project.ProjectId);
        Assert.Single(visibleEntries);
        Assert.Equal(created.RecordId, visibleEntries[0].RecordId);
    }

    [Fact]
    public void DeletedProject_IsMovedToTrash_CanBeRestored_BeforeRetentionExpiry()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();
        var setup = ctx.CreateProjectUserWithAccess("trashuser", "Trash User", "PRJ-T", "Trash Project", "Trash Group", "TrashUser123!");

        Assert.True(ctx.App.TryLocalLogin("trashuser", "TrashUser123!").Success);
        var entry = ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Entry before delete",
            Description = "Created before deleting project."
        });

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);
        Assert.True(ctx.App.DeleteProject(setup.Project.ProjectId));
        Assert.False(ctx.App.DeleteProject(setup.Project.ProjectId));

        var trashed = ctx.App.GetDeletedProjects();
        Assert.Single(trashed);
        Assert.Equal(setup.Project.ProjectId, trashed[0].ProjectId);
        Assert.True(trashed[0].ScheduledDeletionAtUtc > trashed[0].DeletedAtUtc);

        Assert.True(ctx.App.TryLocalLogin("trashuser", "TrashUser123!").Success);
        Assert.Empty(ctx.App.GetProjects());
        Assert.Empty(ctx.App.GetJournalEntries(setup.Project.ProjectId));
        Assert.Throws<UnauthorizedAccessException>(() => ctx.App.CreateJournalEntry(new CreateJournalEntryRequest
        {
            ProjectId = setup.Project.ProjectId,
            Subject = "Should fail",
            Description = "Project is in trash"
        }));

        Assert.True(ctx.App.TryLocalLogin("admin", "AdminPass123!").Success);
        Assert.True(ctx.App.RestoreProject(setup.Project.ProjectId));
        Assert.False(ctx.App.RestoreProject(setup.Project.ProjectId));
        Assert.Empty(ctx.App.GetDeletedProjects());

        Assert.True(ctx.App.TryLocalLogin("trashuser", "TrashUser123!").Success);
        Assert.Single(ctx.App.GetProjects());
        var restoredEntries = ctx.App.GetJournalEntries(setup.Project.ProjectId);
        Assert.Single(restoredEntries);
        Assert.Equal(entry.RecordId, restoredEntries[0].RecordId);
    }

    [Fact]
    public void ExpiredDeletedProject_IsPurgedAutomatically()
    {
        var dbPath = BuildUniqueDatabasePath("project-trash-purge");
        try
        {
            using (var seed = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: false))
            {
                seed.LoginAsAdmin();
                var setup = seed.CreateProjectUserWithAccess("purgeuser", "Purge User", "PRJ-P", "Purge Project", "Purge Group", "PurgeUser123!");

                Assert.True(seed.App.TryLocalLogin("purgeuser", "PurgeUser123!").Success);
                seed.App.CreateJournalEntry(new CreateJournalEntryRequest
                {
                    ProjectId = setup.Project.ProjectId,
                    Subject = "Entry before purge",
                    Description = "Will be removed after retention expiry."
                });

                Assert.True(seed.App.TryLocalLogin("admin", "AdminPass123!").Success);
                Assert.True(seed.App.DeleteProject(setup.Project.ProjectId));

                using var connection = new SqliteConnection($"Data Source={dbPath}");
                connection.Open();
                using var update = connection.CreateCommand();
                update.CommandText =
                    """
                    UPDATE projects
                    SET deleted_at_utc = '2000-01-01T00:00:00.0000000Z',
                        scheduled_deletion_at_utc = '2000-01-02T00:00:00.0000000Z'
                    WHERE project_id = $project_id;
                    """;
                update.Parameters.AddWithValue("$project_id", setup.Project.ProjectId.ToString("D"));
                update.ExecuteNonQuery();
            }

            using var verify = TestAppContext.Create(existingDatabasePath: dbPath, deleteOnDispose: true);
            verify.LoginAsAdmin();

            var projects = verify.App.GetProjects();
            Assert.DoesNotContain(projects, p => p.Code == "PRJ-P");
            Assert.Empty(verify.App.GetDeletedProjects());
            Assert.Empty(verify.App.GetJournalEntries());

            var audits = verify.App.SearchAuditLogs(new AuditSearchFilter());
            Assert.Contains(audits, a => a.Details.Contains("permanently deleted after trash retention period", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            DeleteFileQuietly(dbPath);
        }
    }

    [Fact]
    public void GroupsQuery_PersistsDescription_AndSupportsFilterSortPaging()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        ctx.App.CreateGroup(new CreateGroupRequest
        {
            Name = "Alpha Team",
            Description = "Handles approvals"
        });
        ctx.App.CreateGroup(new CreateGroupRequest
        {
            Name = "Beta Team",
            Description = "Handles escalations"
        });
        ctx.App.CreateGroup(new CreateGroupRequest
        {
            Name = "Gamma Team",
            Description = "Handles controls"
        });

        var filtered = ctx.App.GetGroups(new GroupListQuery
        {
            FilterText = "approval",
            Page = 1,
            PageSize = 30
        });
        Assert.Single(filtered.Items);
        Assert.Equal("Alpha Team", filtered.Items[0].Name);
        Assert.Equal("Handles approvals", filtered.Items[0].Description);

        var sorted = ctx.App.GetGroups(new GroupListQuery
        {
            SortField = "description",
            SortDirection = SortDirection.Desc,
            Page = 1,
            PageSize = 2
        });
        Assert.True(sorted.TotalCount >= 3);
        Assert.Equal(2, sorted.Items.Count);
    }

    [Fact]
    public void UsersQuery_SupportsDisplayedColumnsFilterSortAndPaging()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "casey",
            DisplayName = "Casey Analyst",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "CaseyPass123!"
        });
        ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "zoe",
            DisplayName = "Zoe Auditor",
            Role = AppRole.Auditor,
            IsLocalAccount = true,
            LocalPassword = "ZoePass123!"
        });

        var filteredByUsername = ctx.App.GetUsers(new UserListQuery
        {
            FilterText = "zoe",
            Page = 1,
            PageSize = 30
        });
        Assert.Single(filteredByUsername.Items, x => x.Username == "zoe");

        var filteredByDisplayName = ctx.App.GetUsers(new UserListQuery
        {
            FilterText = "Casey",
            Page = 1,
            PageSize = 30
        });
        Assert.Contains(filteredByDisplayName.Items, x => x.DisplayName == "Casey Analyst");

        var sorted = ctx.App.GetUsers(new UserListQuery
        {
            SortField = "displayName",
            SortDirection = SortDirection.Desc,
            Page = 1,
            PageSize = 1
        });
        Assert.Single(sorted.Items);
        Assert.Equal("zoe", sorted.Items[0].Username);
    }

    [Fact]
    public void UserGroupsQuery_SupportsFilterSortPagingAndAssignmentFlags()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var user = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "member1",
            DisplayName = "Member One",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "MemberOne123!"
        });
        var g1 = ctx.App.CreateGroup(new CreateGroupRequest { Name = "A-Team", Description = "A Desc" });
        var g2 = ctx.App.CreateGroup(new CreateGroupRequest { Name = "B-Team", Description = "B Desc" });
        var g3 = ctx.App.CreateGroup(new CreateGroupRequest { Name = "C-Team", Description = "C Desc" });

        Assert.True(ctx.App.AssignUserToGroup(new AssignUserToGroupRequest { UserId = user.UserId, GroupId = g2.GroupId }));

        var page1 = ctx.App.GetUserGroups(new UserGroupMembershipQuery
        {
            UserId = user.UserId,
            SortField = "name",
            SortDirection = SortDirection.Asc,
            Page = 1,
            PageSize = 2
        });
        var page2 = ctx.App.GetUserGroups(new UserGroupMembershipQuery
        {
            UserId = user.UserId,
            SortField = "name",
            SortDirection = SortDirection.Asc,
            Page = 2,
            PageSize = 2
        });

        Assert.Equal(3, page1.TotalCount);
        Assert.Equal(2, page1.TotalPages);
        Assert.Equal(2, page1.Items.Count);
        Assert.Single(page2.Items);

        var combined = page1.Items.Concat(page2.Items).ToList();
        Assert.Contains(combined, x => x.Name == "B-Team" && x.IsAssigned);
        Assert.Contains(combined, x => x.Name == "A-Team" && !x.IsAssigned);
        Assert.Contains(combined, x => x.Name == "C-Team" && !x.IsAssigned);
    }

    [Fact]
    public void GroupUsersQuery_SupportsFilterSortPagingAndAssignmentFlags()
    {
        using var ctx = TestAppContext.Create();
        ctx.LoginAsAdmin();

        var group = ctx.App.CreateGroup(new CreateGroupRequest { Name = "Ops Team", Description = "Operations" });
        var u1 = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "amy",
            DisplayName = "Amy Alpha",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "AmyAlpha123!"
        });
        var u2 = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "zoe",
            DisplayName = "Zoe Zebra",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "ZoeZebra123!"
        });
        var u3 = ctx.App.CreateUser(new CreateUserRequest
        {
            Username = "bob",
            DisplayName = "Bob Beta",
            Role = AppRole.ProjectUser,
            IsLocalAccount = true,
            LocalPassword = "BobBeta123!"
        });

        Assert.True(ctx.App.AssignUserToGroup(new AssignUserToGroupRequest { UserId = u2.UserId, GroupId = group.GroupId }));

        var page1 = ctx.App.GetGroupUsers(new GroupUserMembershipQuery
        {
            GroupId = group.GroupId,
            SortField = "displayName",
            SortDirection = SortDirection.Asc,
            Page = 1,
            PageSize = 2
        });
        var page2 = ctx.App.GetGroupUsers(new GroupUserMembershipQuery
        {
            GroupId = group.GroupId,
            SortField = "displayName",
            SortDirection = SortDirection.Asc,
            Page = 2,
            PageSize = 2
        });

        Assert.Equal(4, page1.TotalCount);
        Assert.Equal(2, page1.TotalPages);
        Assert.Equal(2, page1.Items.Count);
        Assert.Equal(2, page2.Items.Count);

        var combined = page1.Items.Concat(page2.Items).ToList();
        Assert.Contains(combined, x => x.Username == "zoe" && x.IsAssigned);
        Assert.Contains(combined, x => x.Username == "amy" && !x.IsAssigned);
        Assert.Contains(combined, x => x.Username == "bob" && !x.IsAssigned);

        var assignedOnly = ctx.App.GetGroupUsers(new GroupUserMembershipQuery
        {
            GroupId = group.GroupId,
            Assigned = true
        });

        Assert.Single(assignedOnly.Items);
        Assert.Equal("zoe", assignedOnly.Items[0].Username);

        var filtered = ctx.App.GetGroupUsers(new GroupUserMembershipQuery
        {
            GroupId = group.GroupId,
            FilterText = "beta"
        });

        Assert.Single(filtered.Items);
        Assert.Equal("bob", filtered.Items[0].Username);
    }

    private static string BuildUniqueDatabasePath(string prefix)
    {
        var repoRoot = FindRepoRoot(AppContext.BaseDirectory);
        var path = Path.Combine(repoRoot, ".artifacts", "tests", $"{prefix}-{Guid.NewGuid():N}.db");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        return path;
    }

    private static void DeleteFileQuietly(string path)
    {
        foreach (var candidate in new[] { path, $"{path}-wal", $"{path}-shm" })
        {
            try
            {
                if (File.Exists(candidate))
                {
                    File.Delete(candidate);
                }
            }
            catch
            {
                // Ignore cleanup failures in tests.
            }
        }
    }

    private static IConfiguration BuildConfiguration(string dbPath, bool enableAspNetIdentity, bool enableOidc)
        => new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:SecureJournalSqlite"] = $"Data Source={dbPath}",
                ["Security:JournalEncryptionKey"] = "tests-journal-key",
                ["Security:LocalPasswordMinLength"] = "8",
                ["BootstrapAdmin:Username"] = "admin",
                ["BootstrapAdmin:DisplayName"] = "Startup Admin",
                ["BootstrapAdmin:Password"] = "AdminPass123!",
                ["Authentication:EnableAspNetIdentity"] = enableAspNetIdentity.ToString(),
                ["Authentication:EnableOidc"] = enableOidc.ToString()
            })
            .Build();

    private static SecureJournalAppService CreateService(
        IConfiguration configuration,
        IPrototypeDataStore store,
        PrototypeSharedState shared,
        NullLogger<SecureJournalAppService> logger,
        HttpContextAccessor? accessor = null,
        PrototypeSessionRegistry? sessions = null,
        InMemoryAuthenticationTicketStore? authenticationTickets = null)
    {
        var checksum = new Sha256ChecksumService();
        var journalEncryptor = new JournalFieldEncryptor(
            EncryptionKeyParser.GetKeyBytes(configuration["Security:JournalEncryptionKey"], "journal"));
        var auditEncryptor = new PlaintextAuditFieldEncryptor();

        return new SecureJournalAppService(
            checksum,
            auditEncryptor,
            journalEncryptor,
            new JournalEntryRecordFactory(checksum, journalEncryptor),
            new AuditLogRecordFactory(auditEncryptor, checksum),
            new RecordViewMapper(journalEncryptor, auditEncryptor),
            new ExportContentFormatter(),
            store,
            shared,
            configuration,
            logger,
            accessor,
            sessions,
            authenticationTickets: authenticationTickets);
    }

    private static SecureJournalAppService CreateOidcService(string dbPath, ClaimsPrincipal principal)
    {
        var configuration = BuildConfiguration(dbPath, enableAspNetIdentity: true, enableOidc: true);
        var accessor = new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext
            {
                User = principal
            }
        };

        return CreateService(
            configuration,
            new SqlitePrototypeStore(configuration),
            new PrototypeSharedState(),
            NullLogger<SecureJournalAppService>.Instance,
            accessor);
    }

    private static ClaimsPrincipal CreateOidcPrincipal(string username, string? issuer, string? subject, AppRole? role, string? displayName = null)
    {
        var claims = new List<Claim>
        {
            new("preferred_username", username),
            new("name", displayName ?? username)
        };

        if (!string.IsNullOrWhiteSpace(issuer))
        {
            claims.Add(new Claim("iss", issuer));
        }

        if (!string.IsNullOrWhiteSpace(subject))
        {
            claims.Add(new Claim("sub", subject));
            claims.Add(new Claim(ClaimTypes.NameIdentifier, subject));
        }

        if (role.HasValue)
        {
            claims.Add(new Claim(ClaimTypes.Role, role.Value.ToString()));
        }

        var identity = new ClaimsIdentity(claims, authenticationType: "oidc");
        return new ClaimsPrincipal(identity);
    }

    private static (string? ExternalIssuer, string? ExternalSubject) ReadStoredUserExternalIdentity(string dbPath, string username)
    {
        using var connection = new SqliteConnection($"Data Source={dbPath}");
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT external_issuer, external_subject
            FROM app_users
            WHERE username = $username
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$username", username);

        using var reader = command.ExecuteReader();
        Assert.True(reader.Read(), $"Expected app_users row for username '{username}'.");

        var issuer = reader.IsDBNull(0) ? null : reader.GetString(0);
        var subject = reader.IsDBNull(1) ? null : reader.GetString(1);
        return (issuer, subject);
    }

    private sealed class TestAppContext : IDisposable
    {
        private bool _disposed;

        private TestAppContext(
            ISecureJournalAppService app,
            string databasePath,
            bool deleteOnDispose)
        {
            App = app;
            DatabasePath = databasePath;
            DeleteOnDispose = deleteOnDispose;
        }

        public ISecureJournalAppService App { get; }
        public string DatabasePath { get; }
        public bool DeleteOnDispose { get; }

        public static TestAppContext Create(string? existingDatabasePath = null, bool deleteOnDispose = true)
        {
            var databasePath = existingDatabasePath ?? BuildUniqueDatabasePath();
            Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);

            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:SecureJournalSqlite"] = $"Data Source={databasePath}",
                    ["Security:JournalEncryptionKey"] = "tests-journal-key",
                    ["Security:LocalPasswordMinLength"] = "8",
                    ["BootstrapAdmin:Username"] = "admin",
                    ["BootstrapAdmin:DisplayName"] = "Startup Admin",
                    ["BootstrapAdmin:Password"] = "AdminPass123!"
                })
                .Build();

            var service = CreateService(
                configuration,
                new SqlitePrototypeStore(configuration),
                new PrototypeSharedState(),
                NullLogger<SecureJournalAppService>.Instance);

            return new TestAppContext(service, databasePath, deleteOnDispose);
        }

        public void LoginAsAdmin()
        {
            Assert.True(App.TryLocalLogin("admin", "AdminPass123!").Success);
        }

        public (ProjectOverview Project, GroupOverview Group, UserOverview User) CreateProjectUserWithAccess(
            string username,
            string displayName,
            string projectCode,
            string projectName,
            string groupName,
            string password)
        {
            var project = App.CreateProject(new CreateProjectRequest
            {
                Code = projectCode,
                Name = projectName,
                Description = "Created from test helper"
            });
            var group = App.CreateGroup(new CreateGroupRequest
            {
                Name = groupName
            });
            var user = App.CreateUser(new CreateUserRequest
            {
                Username = username,
                DisplayName = displayName,
                Role = AppRole.ProjectUser,
                IsLocalAccount = true,
                LocalPassword = password
            });

            App.AssignUserToGroup(new AssignUserToGroupRequest
            {
                UserId = user.UserId,
                GroupId = group.GroupId
            });
            App.AssignGroupToProject(new AssignGroupToProjectRequest
            {
                GroupId = group.GroupId,
                ProjectId = project.ProjectId
            });

            return (project, group, user);
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;

            if (!DeleteOnDispose)
            {
                return;
            }

            try
            {
                DeleteFileQuietly(DatabasePath);
            }
            catch
            {
                // Leave the file behind if cleanup fails to avoid masking test failures.
            }
        }

        private static string BuildUniqueDatabasePath()
        {
            var repoRoot = FindRepoRoot(AppContext.BaseDirectory);
            return Path.Combine(repoRoot, ".artifacts", "tests", $"securejournal-test-{Guid.NewGuid():N}.db");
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
