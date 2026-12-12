using System.Globalization;
using Microsoft.Data.Sqlite;
using SecureJournal.Core.Domain;
using SecureJournal.Core.Security;
using SQLitePCL;

namespace SecureJournal.Web.Services;

public sealed record StoredUserRow(
    Guid UserId,
    string Username,
    string DisplayName,
    AppRole Role,
    bool IsLocalAccount,
    string? PasswordHash,
    string? ExternalIssuer = null,
    string? ExternalSubject = null,
    bool IsDisabled = false);

public sealed record StoredProjectRow(
    Guid ProjectId,
    string Code,
    string Name,
    string Description,
    string ProjectEmail,
    string ProjectPhone,
    string ProjectOwner,
    string Department,
    bool IsDisabled = false,
    bool IsSoftDeleted = false,
    DateTime? DeletedAtUtc = null,
    DateTime? ScheduledDeletionAtUtc = null);

public sealed record StoredUserRoleRow(
    Guid UserId,
    AppRole Role);

public sealed record StoredGroupRow(
    Guid GroupId,
    string Name,
    string Description);

public sealed record StoredUserGroupRow(
    Guid UserId,
    Guid GroupId);

public sealed record StoredProjectGroupRow(
    Guid ProjectId,
    Guid GroupId);

public sealed partial class SqlitePrototypeStore : IPrototypeDataStore
{
    private const int SqliteBusyTimeoutMs = 5000;
    private const int ConnectionOpenRetryCount = 3;
    private readonly string _connectionString;
    private bool _initialized;
    private readonly object _initLock = new();

    public SqlitePrototypeStore(IConfiguration configuration)
    {
        var configuredConnectionString = configuration.GetConnectionString("SecureJournalSqlite")
            ?? "Data Source=securejournal.db";
        var builder = new SqliteConnectionStringBuilder(configuredConnectionString)
        {
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = false
        };
        _connectionString = builder.ToString();
    }

    public void Initialize()
    {
        if (_initialized)
        {
            return;
        }

        lock (_initLock)
        {
            if (_initialized)
            {
                return;
            }

            Batteries_V2.Init();
            EnsureDatabaseDirectory();

            using var connection = OpenConnectionInternal();
            using (var pragma = connection.CreateCommand())
            {
                pragma.CommandText =
                    """
                    PRAGMA journal_mode = WAL;
                    PRAGMA synchronous = NORMAL;
                    PRAGMA busy_timeout = 5000;
                    """;
                pragma.ExecuteNonQuery();
            }

            using var command = connection.CreateCommand();
            command.CommandText =
                """
                CREATE TABLE IF NOT EXISTS app_users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    role INTEGER NOT NULL,
                    is_local_account INTEGER NOT NULL,
                    is_disabled INTEGER NOT NULL DEFAULT 0,
                    password_hash TEXT NULL,
                    external_issuer TEXT NULL,
                    external_subject TEXT NULL
                );

                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    code TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    project_email TEXT NOT NULL DEFAULT '',
                    project_phone TEXT NOT NULL DEFAULT '',
                    project_owner TEXT NOT NULL DEFAULT '',
                    department TEXT NOT NULL DEFAULT '',
                    is_disabled INTEGER NOT NULL DEFAULT 0,
                    is_soft_deleted INTEGER NOT NULL DEFAULT 0,
                    deleted_at_utc TEXT NULL,
                    scheduled_deletion_at_utc TEXT NULL
                );

                CREATE TABLE IF NOT EXISTS groups_ref (
                    group_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS user_groups (
                    user_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES app_users(user_id) ON DELETE CASCADE,
                    FOREIGN KEY (group_id) REFERENCES groups_ref(group_id) ON DELETE CASCADE,
                    PRIMARY KEY (user_id, group_id)
                );

                CREATE TABLE IF NOT EXISTS user_roles (
                    user_id TEXT NOT NULL,
                    role INTEGER NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES app_users(user_id) ON DELETE CASCADE,
                    PRIMARY KEY (user_id, role)
                );

                CREATE TABLE IF NOT EXISTS project_groups (
                    project_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
                    FOREIGN KEY (group_id) REFERENCES groups_ref(group_id) ON DELETE CASCADE,
                    PRIMARY KEY (project_id, group_id)
                );

                CREATE TABLE IF NOT EXISTS journal_entries (
                    record_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    created_by_user_id TEXT NOT NULL,
                    created_by_username TEXT NOT NULL,
                    subject_ciphertext TEXT NOT NULL,
                    description_ciphertext TEXT NOT NULL,
                    notes_ciphertext TEXT NOT NULL,
                    result_ciphertext TEXT NOT NULL,
                    subject_checksum TEXT NOT NULL,
                    description_checksum TEXT NOT NULL,
                    notes_checksum TEXT NOT NULL,
                    result_checksum TEXT NOT NULL,
                    full_record_checksum TEXT NOT NULL,
                    is_soft_deleted INTEGER NOT NULL DEFAULT 0,
                    deleted_at_utc TEXT NULL,
                    deleted_by_user_id TEXT NULL,
                    deleted_by_username TEXT NULL,
                    delete_reason TEXT NULL,
                    FOREIGN KEY (project_id) REFERENCES projects(project_id),
                    FOREIGN KEY (created_by_user_id) REFERENCES app_users(user_id)
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    actor_user_id TEXT NULL,
                    actor_username TEXT NOT NULL,
                    action INTEGER NOT NULL,
                    entity_type INTEGER NOT NULL,
                    entity_id TEXT NULL,
                    project_id TEXT NULL,
                    outcome INTEGER NOT NULL,
                    details_ciphertext TEXT NOT NULL,
                    details_checksum TEXT NOT NULL,
                    FOREIGN KEY (project_id) REFERENCES projects(project_id)
                );

                CREATE INDEX IF NOT EXISTS ix_projects_name ON projects(name);
                CREATE INDEX IF NOT EXISTS ix_projects_description ON projects(description);
                CREATE INDEX IF NOT EXISTS ix_app_users_display_name ON app_users(display_name);
                CREATE INDEX IF NOT EXISTS ix_groups_ref_description ON groups_ref(description);
                CREATE INDEX IF NOT EXISTS ix_user_groups_group_id ON user_groups(group_id);
                CREATE INDEX IF NOT EXISTS ix_project_groups_group_id ON project_groups(group_id);
                CREATE INDEX IF NOT EXISTS ix_journal_entries_created_at_utc ON journal_entries(created_at_utc);
                CREATE INDEX IF NOT EXISTS ix_audit_logs_timestamp_utc ON audit_logs(timestamp_utc);
                """;
            command.ExecuteNonQuery();
            EnsureAppUserColumns(connection);
            EnsureProjectColumns(connection);
            EnsureGroupColumns(connection);
            EnsureJournalEntrySchema(connection);
            EnsureAttachmentSchema(connection);
            EnsureFavoriteSchema(connection);

            _initialized = true;
        }
    }

    public IReadOnlyList<StoredUserRow> LoadUsers()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT user_id, username, display_name, role, is_local_account, is_disabled, password_hash, external_issuer, external_subject
            FROM app_users
            ORDER BY username;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredUserRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserRow(
                UserId: Guid.Parse(reader.GetString(0)),
                Username: reader.GetString(1),
                DisplayName: reader.GetString(2),
                Role: (AppRole)reader.GetInt32(3),
                IsLocalAccount: reader.GetInt64(4) == 1,
                IsDisabled: reader.GetInt64(5) == 1,
                PasswordHash: reader.IsDBNull(6) ? null : reader.GetString(6),
                ExternalIssuer: reader.IsDBNull(7) ? null : reader.GetString(7),
                ExternalSubject: reader.IsDBNull(8) ? null : reader.GetString(8)));
        }

        return rows;
    }

    public IReadOnlyList<StoredProjectRow> LoadProjects()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT project_id, code, name, description, project_email, project_phone, project_owner, department, is_disabled, is_soft_deleted, deleted_at_utc, scheduled_deletion_at_utc
            FROM projects
            ORDER BY code;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredProjectRow>();
        while (reader.Read())
        {
            rows.Add(new StoredProjectRow(
                ProjectId: Guid.Parse(reader.GetString(0)),
                Code: reader.GetString(1),
                Name: reader.GetString(2),
                Description: reader.GetString(3),
                ProjectEmail: reader.GetString(4),
                ProjectPhone: reader.GetString(5),
                ProjectOwner: reader.GetString(6),
                Department: reader.GetString(7),
                IsDisabled: reader.GetInt64(8) == 1,
                IsSoftDeleted: reader.GetInt64(9) == 1,
                DeletedAtUtc: reader.IsDBNull(10) ? null : ParseUtc(reader.GetString(10)),
                ScheduledDeletionAtUtc: reader.IsDBNull(11) ? null : ParseUtc(reader.GetString(11))));
        }

        return rows;
    }

    public IReadOnlyList<StoredUserRoleRow> LoadUserRoles()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT user_id, role
            FROM user_roles
            ORDER BY user_id, role;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredUserRoleRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserRoleRow(
                UserId: Guid.Parse(reader.GetString(0)),
                Role: (AppRole)reader.GetInt32(1)));
        }

        return rows;
    }

    public IReadOnlyList<StoredGroupRow> LoadGroups()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT group_id, name, description
            FROM groups_ref
            ORDER BY name;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredGroupRow>();
        while (reader.Read())
        {
            rows.Add(new StoredGroupRow(
                GroupId: Guid.Parse(reader.GetString(0)),
                Name: reader.GetString(1),
                Description: reader.GetString(2)));
        }

        return rows;
    }

    public IReadOnlyList<StoredUserGroupRow> LoadUserGroups()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT user_id, group_id
            FROM user_groups
            ORDER BY user_id, group_id;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredUserGroupRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserGroupRow(
                UserId: Guid.Parse(reader.GetString(0)),
                GroupId: Guid.Parse(reader.GetString(1))));
        }

        return rows;
    }

    public IReadOnlyList<StoredProjectGroupRow> LoadProjectGroups()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT project_id, group_id
            FROM project_groups
            ORDER BY project_id, group_id;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredProjectGroupRow>();
        while (reader.Read())
        {
            rows.Add(new StoredProjectGroupRow(
                ProjectId: Guid.Parse(reader.GetString(0)),
                GroupId: Guid.Parse(reader.GetString(1))));
        }

        return rows;
    }

    public StorePagedResult<StoredProjectRow> QueryProjects(StoreListQuery query, IReadOnlyCollection<Guid>? visibleProjectIds = null)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        var sortColumn = ResolveProjectSortColumn(query.SortField);
        var sortDirection = query.SortDescending ? "DESC" : "ASC";
        var filter = query.FilterText?.Trim() ?? string.Empty;
        var whereClauses = new List<string>();

        using var countCommand = connection.CreateCommand();
        using var itemsCommand = connection.CreateCommand();

        if (!string.IsNullOrWhiteSpace(filter))
        {
            var filterClause = query.IncludeDescriptionInProjectFilter
                ? "(code LIKE $filter ESCAPE '\\' OR name LIKE $filter ESCAPE '\\' OR description LIKE $filter ESCAPE '\\')"
                : "(code LIKE $filter ESCAPE '\\' OR name LIKE $filter ESCAPE '\\')";
            whereClauses.Add(filterClause);
            var filterValue = $"%{EscapeLikeLikePattern(filter)}%";
            countCommand.Parameters.AddWithValue("$filter", filterValue);
            itemsCommand.Parameters.AddWithValue("$filter", filterValue);
        }

        if (visibleProjectIds is { Count: > 0 })
        {
            var parameterNames = new List<string>(visibleProjectIds.Count);
            var index = 0;
            foreach (var id in visibleProjectIds)
            {
                var parameterName = $"$project_scope_{index++}";
                parameterNames.Add(parameterName);
                countCommand.Parameters.AddWithValue(parameterName, id.ToString("D"));
                itemsCommand.Parameters.AddWithValue(parameterName, id.ToString("D"));
            }

            whereClauses.Add($"project_id IN ({string.Join(", ", parameterNames)})");
        }
        else if (visibleProjectIds is { Count: 0 })
        {
            return new StorePagedResult<StoredProjectRow>(Array.Empty<StoredProjectRow>(), 0);
        }

        var whereSql = whereClauses.Count == 0
            ? string.Empty
            : $"WHERE {string.Join(" AND ", whereClauses)}";
        var activeWhereSql = string.IsNullOrWhiteSpace(whereSql)
            ? "WHERE is_soft_deleted = 0"
            : $"{whereSql} AND is_soft_deleted = 0";

        countCommand.CommandText = $"SELECT COUNT(1) FROM projects {activeWhereSql};";
        var totalCount = Convert.ToInt32(countCommand.ExecuteScalar() ?? 0);

        var skip = (query.Page - 1) * query.PageSize;
        itemsCommand.CommandText =
            $$"""
            SELECT project_id, code, name, description, project_email, project_phone, project_owner, department, is_disabled, is_soft_deleted, deleted_at_utc, scheduled_deletion_at_utc
            FROM projects
            {{activeWhereSql}}
            ORDER BY {{sortColumn}} {{sortDirection}}, project_id ASC
            LIMIT $take OFFSET $skip;
            """;

        itemsCommand.Parameters.AddWithValue("$take", query.PageSize);
        itemsCommand.Parameters.AddWithValue("$skip", skip);

        using var reader = itemsCommand.ExecuteReader();
        var rows = new List<StoredProjectRow>();
        while (reader.Read())
        {
            rows.Add(new StoredProjectRow(
                ProjectId: Guid.Parse(reader.GetString(0)),
                Code: reader.GetString(1),
                Name: reader.GetString(2),
                Description: reader.GetString(3),
                ProjectEmail: reader.GetString(4),
                ProjectPhone: reader.GetString(5),
                ProjectOwner: reader.GetString(6),
                Department: reader.GetString(7),
                IsDisabled: reader.GetInt64(8) == 1,
                IsSoftDeleted: reader.GetInt64(9) == 1,
                DeletedAtUtc: reader.IsDBNull(10) ? null : ParseUtc(reader.GetString(10)),
                ScheduledDeletionAtUtc: reader.IsDBNull(11) ? null : ParseUtc(reader.GetString(11))));
        }

        return new StorePagedResult<StoredProjectRow>(rows, totalCount);
    }

    public StorePagedResult<StoredUserRow> QueryUsers(StoreListQuery query)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        var sortColumn = ResolveUserSortColumn(query.SortField);
        var sortDirection = query.SortDescending ? "DESC" : "ASC";
        var filter = query.FilterText?.Trim() ?? string.Empty;

        using var countCommand = connection.CreateCommand();
        using var itemsCommand = connection.CreateCommand();

        var whereSql = string.Empty;
        if (!string.IsNullOrWhiteSpace(filter))
        {
            whereSql = "WHERE (username LIKE $filter ESCAPE '\\' OR display_name LIKE $filter ESCAPE '\\')";
            var filterValue = $"%{EscapeLikeLikePattern(filter)}%";
            countCommand.Parameters.AddWithValue("$filter", filterValue);
            itemsCommand.Parameters.AddWithValue("$filter", filterValue);
        }

        countCommand.CommandText = $"SELECT COUNT(1) FROM app_users {whereSql};";
        var totalCount = Convert.ToInt32(countCommand.ExecuteScalar() ?? 0);

        var skip = (query.Page - 1) * query.PageSize;
        itemsCommand.CommandText =
            $$"""
            SELECT user_id, username, display_name, role, is_local_account, is_disabled, password_hash, external_issuer, external_subject
            FROM app_users
            {{whereSql}}
            ORDER BY {{sortColumn}} {{sortDirection}}, user_id ASC
            LIMIT $take OFFSET $skip;
            """;

        itemsCommand.Parameters.AddWithValue("$take", query.PageSize);
        itemsCommand.Parameters.AddWithValue("$skip", skip);

        using var reader = itemsCommand.ExecuteReader();
        var rows = new List<StoredUserRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserRow(
                UserId: Guid.Parse(reader.GetString(0)),
                Username: reader.GetString(1),
                DisplayName: reader.GetString(2),
                Role: (AppRole)reader.GetInt32(3),
                IsLocalAccount: reader.GetInt64(4) == 1,
                IsDisabled: reader.GetInt64(5) == 1,
                PasswordHash: reader.IsDBNull(6) ? null : reader.GetString(6),
                ExternalIssuer: reader.IsDBNull(7) ? null : reader.GetString(7),
                ExternalSubject: reader.IsDBNull(8) ? null : reader.GetString(8)));
        }

        return new StorePagedResult<StoredUserRow>(rows, totalCount);
    }

    public StorePagedResult<StoredGroupRow> QueryGroups(StoreListQuery query)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        var sortColumn = ResolveGroupSortColumn(query.SortField);
        var sortDirection = query.SortDescending ? "DESC" : "ASC";
        var filter = query.FilterText?.Trim() ?? string.Empty;

        using var countCommand = connection.CreateCommand();
        using var itemsCommand = connection.CreateCommand();

        var whereSql = string.Empty;
        if (!string.IsNullOrWhiteSpace(filter))
        {
            whereSql = "WHERE (name LIKE $filter ESCAPE '\\' OR description LIKE $filter ESCAPE '\\')";
            var filterValue = $"%{EscapeLikeLikePattern(filter)}%";
            countCommand.Parameters.AddWithValue("$filter", filterValue);
            itemsCommand.Parameters.AddWithValue("$filter", filterValue);
        }

        countCommand.CommandText = $"SELECT COUNT(1) FROM groups_ref {whereSql};";
        var totalCount = Convert.ToInt32(countCommand.ExecuteScalar() ?? 0);

        var skip = (query.Page - 1) * query.PageSize;
        itemsCommand.CommandText =
            $$"""
            SELECT group_id, name, description
            FROM groups_ref
            {{whereSql}}
            ORDER BY {{sortColumn}} {{sortDirection}}, group_id ASC
            LIMIT $take OFFSET $skip;
            """;

        itemsCommand.Parameters.AddWithValue("$take", query.PageSize);
        itemsCommand.Parameters.AddWithValue("$skip", skip);

        using var reader = itemsCommand.ExecuteReader();
        var rows = new List<StoredGroupRow>();
        while (reader.Read())
        {
            rows.Add(new StoredGroupRow(
                GroupId: Guid.Parse(reader.GetString(0)),
                Name: reader.GetString(1),
                Description: reader.GetString(2)));
        }

        return new StorePagedResult<StoredGroupRow>(rows, totalCount);
    }

    public StorePagedResult<StoredGroupAccessRow> QueryProjectGroups(Guid projectId, StoreListQuery query)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        var sortColumn = ResolveGroupAccessSortColumn(query.SortField);
        var sortDirection = query.SortDescending ? "DESC" : "ASC";
        var filter = query.FilterText?.Trim() ?? string.Empty;

        using var countCommand = connection.CreateCommand();
        using var itemsCommand = connection.CreateCommand();

        countCommand.Parameters.AddWithValue("$project_id", projectId.ToString("D"));
        itemsCommand.Parameters.AddWithValue("$project_id", projectId.ToString("D"));

        var whereClauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(filter))
        {
            whereClauses.Add("(g.name LIKE $filter ESCAPE '\\' OR g.description LIKE $filter ESCAPE '\\')");
            var filterValue = $"%{EscapeLikeLikePattern(filter)}%";
            countCommand.Parameters.AddWithValue("$filter", filterValue);
            itemsCommand.Parameters.AddWithValue("$filter", filterValue);
        }

        if (query.Assigned.HasValue)
        {
            whereClauses.Add(query.Assigned.Value ? "pg.group_id IS NOT NULL" : "pg.group_id IS NULL");
        }

        var whereSql = whereClauses.Count == 0
            ? string.Empty
            : $"WHERE {string.Join(" AND ", whereClauses)}";

        countCommand.CommandText =
            $$"""
            SELECT COUNT(1)
            FROM groups_ref g
            LEFT JOIN project_groups pg ON pg.group_id = g.group_id AND pg.project_id = $project_id
            {{whereSql}};
            """;
        var totalCount = Convert.ToInt32(countCommand.ExecuteScalar() ?? 0);

        var skip = (query.Page - 1) * query.PageSize;
        itemsCommand.CommandText =
            $$"""
            SELECT
                g.group_id,
                g.name,
                g.description,
                CASE WHEN pg.group_id IS NULL THEN 0 ELSE 1 END AS is_assigned
            FROM groups_ref g
            LEFT JOIN project_groups pg ON pg.group_id = g.group_id AND pg.project_id = $project_id
            {{whereSql}}
            ORDER BY {{sortColumn}} {{sortDirection}}, g.group_id ASC
            LIMIT $take OFFSET $skip;
            """;

        itemsCommand.Parameters.AddWithValue("$take", query.PageSize);
        itemsCommand.Parameters.AddWithValue("$skip", skip);

        using var reader = itemsCommand.ExecuteReader();
        var rows = new List<StoredGroupAccessRow>();
        while (reader.Read())
        {
            rows.Add(new StoredGroupAccessRow(
                GroupId: Guid.Parse(reader.GetString(0)),
                Name: reader.GetString(1),
                Description: reader.GetString(2),
                IsAssigned: reader.GetInt64(3) == 1));
        }

        return new StorePagedResult<StoredGroupAccessRow>(rows, totalCount);
    }

    public StorePagedResult<StoredGroupAccessRow> QueryUserGroups(Guid userId, StoreListQuery query)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        var sortColumn = ResolveGroupAccessSortColumn(query.SortField);
        var sortDirection = query.SortDescending ? "DESC" : "ASC";
        var filter = query.FilterText?.Trim() ?? string.Empty;

        using var countCommand = connection.CreateCommand();
        using var itemsCommand = connection.CreateCommand();

        countCommand.Parameters.AddWithValue("$user_id", userId.ToString("D"));
        itemsCommand.Parameters.AddWithValue("$user_id", userId.ToString("D"));

        var whereClauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(filter))
        {
            whereClauses.Add("(g.name LIKE $filter ESCAPE '\\' OR g.description LIKE $filter ESCAPE '\\')");
            var filterValue = $"%{EscapeLikeLikePattern(filter)}%";
            countCommand.Parameters.AddWithValue("$filter", filterValue);
            itemsCommand.Parameters.AddWithValue("$filter", filterValue);
        }

        if (query.Assigned.HasValue)
        {
            whereClauses.Add(query.Assigned.Value ? "ug.group_id IS NOT NULL" : "ug.group_id IS NULL");
        }

        var whereSql = whereClauses.Count == 0
            ? string.Empty
            : $"WHERE {string.Join(" AND ", whereClauses)}";

        countCommand.CommandText =
            $$"""
            SELECT COUNT(1)
            FROM groups_ref g
            LEFT JOIN user_groups ug ON ug.group_id = g.group_id AND ug.user_id = $user_id
            {{whereSql}};
            """;
        var totalCount = Convert.ToInt32(countCommand.ExecuteScalar() ?? 0);

        var skip = (query.Page - 1) * query.PageSize;
        itemsCommand.CommandText =
            $$"""
            SELECT
                g.group_id,
                g.name,
                g.description,
                CASE WHEN ug.group_id IS NULL THEN 0 ELSE 1 END AS is_assigned
            FROM groups_ref g
            LEFT JOIN user_groups ug ON ug.group_id = g.group_id AND ug.user_id = $user_id
            {{whereSql}}
            ORDER BY {{sortColumn}} {{sortDirection}}, g.group_id ASC
            LIMIT $take OFFSET $skip;
            """;

        itemsCommand.Parameters.AddWithValue("$take", query.PageSize);
        itemsCommand.Parameters.AddWithValue("$skip", skip);

        using var reader = itemsCommand.ExecuteReader();
        var rows = new List<StoredGroupAccessRow>();
        while (reader.Read())
        {
            rows.Add(new StoredGroupAccessRow(
                GroupId: Guid.Parse(reader.GetString(0)),
                Name: reader.GetString(1),
                Description: reader.GetString(2),
                IsAssigned: reader.GetInt64(3) == 1));
        }

        return new StorePagedResult<StoredGroupAccessRow>(rows, totalCount);
    }

    public StorePagedResult<StoredUserAccessRow> QueryGroupUsers(Guid groupId, StoreListQuery query)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        var sortColumn = ResolveGroupUserAccessSortColumn(query.SortField);
        var sortDirection = query.SortDescending ? "DESC" : "ASC";
        var filter = query.FilterText?.Trim() ?? string.Empty;

        using var countCommand = connection.CreateCommand();
        using var itemsCommand = connection.CreateCommand();

        countCommand.Parameters.AddWithValue("$group_id", groupId.ToString("D"));
        itemsCommand.Parameters.AddWithValue("$group_id", groupId.ToString("D"));

        var whereClauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(filter))
        {
            whereClauses.Add("(u.username LIKE $filter ESCAPE '\\' OR u.display_name LIKE $filter ESCAPE '\\')");
            var filterValue = $"%{EscapeLikeLikePattern(filter)}%";
            countCommand.Parameters.AddWithValue("$filter", filterValue);
            itemsCommand.Parameters.AddWithValue("$filter", filterValue);
        }

        if (query.Assigned.HasValue)
        {
            whereClauses.Add(query.Assigned.Value ? "ug.user_id IS NOT NULL" : "ug.user_id IS NULL");
        }

        var whereSql = whereClauses.Count == 0
            ? string.Empty
            : $"WHERE {string.Join(" AND ", whereClauses)}";

        countCommand.CommandText =
            $$"""
            SELECT COUNT(1)
            FROM app_users u
            LEFT JOIN user_groups ug ON ug.user_id = u.user_id AND ug.group_id = $group_id
            {{whereSql}};
            """;
        var totalCount = Convert.ToInt32(countCommand.ExecuteScalar() ?? 0);

        var skip = (query.Page - 1) * query.PageSize;
        itemsCommand.CommandText =
            $$"""
            SELECT
                u.user_id,
                u.username,
                u.display_name,
                CASE WHEN ug.user_id IS NULL THEN 0 ELSE 1 END AS is_assigned
            FROM app_users u
            LEFT JOIN user_groups ug ON ug.user_id = u.user_id AND ug.group_id = $group_id
            {{whereSql}}
            ORDER BY {{sortColumn}} {{sortDirection}}, u.user_id ASC
            LIMIT $take OFFSET $skip;
            """;

        itemsCommand.Parameters.AddWithValue("$take", query.PageSize);
        itemsCommand.Parameters.AddWithValue("$skip", skip);

        using var reader = itemsCommand.ExecuteReader();
        var rows = new List<StoredUserAccessRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserAccessRow(
                UserId: Guid.Parse(reader.GetString(0)),
                Username: reader.GetString(1),
                DisplayName: reader.GetString(2),
                IsAssigned: reader.GetInt64(3) == 1));
        }

        return new StorePagedResult<StoredUserAccessRow>(rows, totalCount);
    }

    public IReadOnlyList<StoredProjectGroupNameRow> LoadProjectGroupNamesForProjects(IReadOnlyCollection<Guid> projectIds)
    {
        Initialize();
        if (projectIds.Count == 0)
        {
            return Array.Empty<StoredProjectGroupNameRow>();
        }

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();

        var parameterNames = new List<string>(projectIds.Count);
        var index = 0;
        foreach (var projectId in projectIds)
        {
            var parameterName = $"$project_id_{index++}";
            parameterNames.Add(parameterName);
            command.Parameters.AddWithValue(parameterName, projectId.ToString("D"));
        }

        command.CommandText =
            $$"""
            SELECT pg.project_id, g.name
            FROM project_groups pg
            INNER JOIN groups_ref g ON g.group_id = pg.group_id
            WHERE pg.project_id IN ({{string.Join(", ", parameterNames)}})
            ORDER BY pg.project_id, g.name;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredProjectGroupNameRow>();
        while (reader.Read())
        {
            rows.Add(new StoredProjectGroupNameRow(
                ProjectId: Guid.Parse(reader.GetString(0)),
                GroupName: reader.GetString(1)));
        }

        return rows;
    }

    public IReadOnlyList<StoredUserGroupNameRow> LoadUserGroupNamesForUsers(IReadOnlyCollection<Guid> userIds)
    {
        Initialize();
        if (userIds.Count == 0)
        {
            return Array.Empty<StoredUserGroupNameRow>();
        }

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();

        var parameterNames = new List<string>(userIds.Count);
        var index = 0;
        foreach (var userId in userIds)
        {
            var parameterName = $"$user_id_{index++}";
            parameterNames.Add(parameterName);
            command.Parameters.AddWithValue(parameterName, userId.ToString("D"));
        }

        command.CommandText =
            $$"""
            SELECT ug.user_id, g.name
            FROM user_groups ug
            INNER JOIN groups_ref g ON g.group_id = ug.group_id
            WHERE ug.user_id IN ({{string.Join(", ", parameterNames)}})
            ORDER BY ug.user_id, g.name;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredUserGroupNameRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserGroupNameRow(
                UserId: Guid.Parse(reader.GetString(0)),
                GroupName: reader.GetString(1)));
        }

        return rows;
    }

    public IReadOnlyList<StoredUserRoleRow> LoadUserRolesForUsers(IReadOnlyCollection<Guid> userIds)
    {
        Initialize();
        if (userIds.Count == 0)
        {
            return Array.Empty<StoredUserRoleRow>();
        }

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();

        var parameterNames = new List<string>(userIds.Count);
        var index = 0;
        foreach (var userId in userIds)
        {
            var parameterName = $"$role_user_id_{index++}";
            parameterNames.Add(parameterName);
            command.Parameters.AddWithValue(parameterName, userId.ToString("D"));
        }

        command.CommandText =
            $$"""
            SELECT user_id, role
            FROM user_roles
            WHERE user_id IN ({{string.Join(", ", parameterNames)}})
            ORDER BY user_id, role;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredUserRoleRow>();
        while (reader.Read())
        {
            rows.Add(new StoredUserRoleRow(
                UserId: Guid.Parse(reader.GetString(0)),
                Role: (AppRole)reader.GetInt32(1)));
        }

        return rows;
    }

    public IReadOnlyList<StoredGroupMemberNameRow> LoadGroupMemberNames(IReadOnlyCollection<Guid> groupIds)
    {
        Initialize();
        if (groupIds.Count == 0)
        {
            return Array.Empty<StoredGroupMemberNameRow>();
        }

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();

        var parameterNames = new List<string>(groupIds.Count);
        var index = 0;
        foreach (var groupId in groupIds)
        {
            var parameterName = $"$member_group_id_{index++}";
            parameterNames.Add(parameterName);
            command.Parameters.AddWithValue(parameterName, groupId.ToString("D"));
        }

        command.CommandText =
            $$"""
            SELECT ug.group_id, u.display_name
            FROM user_groups ug
            INNER JOIN app_users u ON u.user_id = ug.user_id
            WHERE ug.group_id IN ({{string.Join(", ", parameterNames)}})
            ORDER BY ug.group_id, u.display_name;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredGroupMemberNameRow>();
        while (reader.Read())
        {
            rows.Add(new StoredGroupMemberNameRow(
                GroupId: Guid.Parse(reader.GetString(0)),
                DisplayName: reader.GetString(1)));
        }

        return rows;
    }

    public IReadOnlyList<StoredGroupProjectCodeRow> LoadGroupProjectCodes(IReadOnlyCollection<Guid> groupIds)
    {
        Initialize();
        if (groupIds.Count == 0)
        {
            return Array.Empty<StoredGroupProjectCodeRow>();
        }

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();

        var parameterNames = new List<string>(groupIds.Count);
        var index = 0;
        foreach (var groupId in groupIds)
        {
            var parameterName = $"$project_group_id_{index++}";
            parameterNames.Add(parameterName);
            command.Parameters.AddWithValue(parameterName, groupId.ToString("D"));
        }

        command.CommandText =
            $$"""
            SELECT pg.group_id, p.code
            FROM project_groups pg
            INNER JOIN projects p ON p.project_id = pg.project_id
            WHERE pg.group_id IN ({{string.Join(", ", parameterNames)}})
            ORDER BY pg.group_id, p.code;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<StoredGroupProjectCodeRow>();
        while (reader.Read())
        {
            rows.Add(new StoredGroupProjectCodeRow(
                GroupId: Guid.Parse(reader.GetString(0)),
                ProjectCode: reader.GetString(1)));
        }

        return rows;
    }

    public bool HasPostQuantumEntries()
    {
        Initialize();
        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT EXISTS(SELECT 1 FROM journal_entries WHERE subject_ciphertext LIKE $prefix)";
        command.Parameters.AddWithValue("$prefix", PostQuantumJournalFieldEncryptor.Prefix + "%");
        return (long)command.ExecuteScalar()! != 0;
    }

    public IReadOnlyList<JournalEntryRecord> LoadJournalEntries()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT
                record_id, project_id, created_at_utc, created_by_user_id, created_by_username,
                subject_ciphertext, description_ciphertext, notes_ciphertext, result_ciphertext,
                subject_checksum, description_checksum, notes_checksum, result_checksum,
                full_record_checksum, is_soft_deleted, deleted_at_utc, deleted_by_user_id, deleted_by_username, delete_reason
            FROM journal_entries;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<JournalEntryRecord>();
        while (reader.Read())
        {
            var record = new JournalEntryRecord
            {
                RecordId = Guid.Parse(reader.GetString(0)),
                ProjectId = Guid.Parse(reader.GetString(1)),
                CreatedAtUtc = ParseUtc(reader.GetString(2)),
                CreatedByUserId = Guid.Parse(reader.GetString(3)),
                CreatedByUsername = reader.GetString(4),
                SubjectCiphertext = reader.GetString(5),
                DescriptionCiphertext = reader.GetString(6),
                NotesCiphertext = reader.GetString(7),
                ResultCiphertext = reader.GetString(8),
                SubjectChecksum = reader.GetString(9),
                DescriptionChecksum = reader.GetString(10),
                NotesChecksum = reader.GetString(11),
                ResultChecksum = reader.GetString(12),
                FullRecordChecksum = reader.GetString(13)
            };

            var isSoftDeleted = reader.GetInt64(14) == 1;
            if (isSoftDeleted)
            {
                record.MarkSoftDeleted(new SoftDeleteMetadata(
                    DeletedAtUtc: reader.IsDBNull(15) ? record.CreatedAtUtc : ParseUtc(reader.GetString(15)),
                    DeletedByUserId: reader.IsDBNull(16) ? Guid.Empty : Guid.Parse(reader.GetString(16)),
                    DeletedByUsername: reader.IsDBNull(17) ? "unknown" : reader.GetString(17),
                    Reason: reader.IsDBNull(18) ? string.Empty : reader.GetString(18)));
            }

            rows.Add(record);
        }

        return rows;
    }

    public IReadOnlyList<AuditLogRecord> LoadAuditLogs()
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT
                audit_id, timestamp_utc, actor_user_id, actor_username, action,
                entity_type, entity_id, project_id, outcome, details_ciphertext, details_checksum
            FROM audit_logs;
            """;

        using var reader = command.ExecuteReader();
        var rows = new List<AuditLogRecord>();
        while (reader.Read())
        {
            rows.Add(new AuditLogRecord(
                AuditId: Guid.Parse(reader.GetString(0)),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                ActorUserId: reader.IsDBNull(2) ? null : Guid.Parse(reader.GetString(2)),
                ActorUsername: reader.GetString(3),
                Action: (AuditActionType)reader.GetInt32(4),
                EntityType: (AuditEntityType)reader.GetInt32(5),
                EntityId: reader.IsDBNull(6) ? null : reader.GetString(6),
                ProjectId: reader.IsDBNull(7) ? null : Guid.Parse(reader.GetString(7)),
                Outcome: (AuditOutcome)reader.GetInt32(8),
                DetailsCiphertext: reader.GetString(9),
                DetailsChecksum: reader.GetString(10)));
        }

        return rows;
    }

    public void UpsertJournalEntry(JournalEntryRecord record)
    {
        Initialize();
        using var connection = OpenConnectionInternal();
        WriteJournalEntry(connection, null, record);
    }

    private void WriteJournalEntry(SqliteConnection connection, SqliteTransaction? transaction, JournalEntryRecord record)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            INSERT INTO journal_entries (
                record_id, project_id, created_at_utc, created_by_user_id, created_by_username,
                subject_ciphertext, description_ciphertext, notes_ciphertext, result_ciphertext,
                subject_checksum, description_checksum, notes_checksum, result_checksum,
                full_record_checksum, is_soft_deleted, deleted_at_utc, deleted_by_user_id, deleted_by_username, delete_reason
            ) VALUES (
                $record_id, $project_id, $created_at_utc, $created_by_user_id, $created_by_username,
                $subject_ciphertext, $description_ciphertext, $notes_ciphertext, $result_ciphertext,
                $subject_checksum, $description_checksum, $notes_checksum, $result_checksum,
                $full_record_checksum, $is_soft_deleted, $deleted_at_utc, $deleted_by_user_id, $deleted_by_username, $delete_reason
            )
            ON CONFLICT(record_id) DO UPDATE SET
                project_id = excluded.project_id,
                created_at_utc = excluded.created_at_utc,
                created_by_user_id = excluded.created_by_user_id,
                created_by_username = excluded.created_by_username,
                subject_ciphertext = excluded.subject_ciphertext,
                description_ciphertext = excluded.description_ciphertext,
                notes_ciphertext = excluded.notes_ciphertext,
                result_ciphertext = excluded.result_ciphertext,
                subject_checksum = excluded.subject_checksum,
                description_checksum = excluded.description_checksum,
                notes_checksum = excluded.notes_checksum,
                result_checksum = excluded.result_checksum,
                full_record_checksum = excluded.full_record_checksum,
                is_soft_deleted = excluded.is_soft_deleted,
                deleted_at_utc = excluded.deleted_at_utc,
                deleted_by_user_id = excluded.deleted_by_user_id,
                deleted_by_username = excluded.deleted_by_username,
                delete_reason = excluded.delete_reason;
            """;

        BindJournalParameters(command, record);
        command.ExecuteNonQuery();
    }

    public void UpsertUser(StoredUserRow user)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT INTO app_users (user_id, username, display_name, role, is_local_account, is_disabled, password_hash, external_issuer, external_subject)
            VALUES ($user_id, $username, $display_name, $role, $is_local_account, $is_disabled, $password_hash, $external_issuer, $external_subject)
            ON CONFLICT(user_id) DO UPDATE SET
                username = excluded.username,
                display_name = excluded.display_name,
                role = excluded.role,
                is_local_account = excluded.is_local_account,
                is_disabled = excluded.is_disabled,
                password_hash = excluded.password_hash,
                external_issuer = excluded.external_issuer,
                external_subject = excluded.external_subject;
            """;

        command.Parameters.AddWithValue("$user_id", user.UserId.ToString("D"));
        command.Parameters.AddWithValue("$username", user.Username);
        command.Parameters.AddWithValue("$display_name", user.DisplayName);
        command.Parameters.AddWithValue("$role", (int)user.Role);
        command.Parameters.AddWithValue("$is_local_account", user.IsLocalAccount ? 1 : 0);
        command.Parameters.AddWithValue("$is_disabled", user.IsDisabled ? 1 : 0);
        command.Parameters.AddWithValue("$password_hash", user.PasswordHash ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$external_issuer", user.ExternalIssuer ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$external_subject", user.ExternalSubject ?? (object)DBNull.Value);
        command.ExecuteNonQuery();
    }

    public void UpsertProject(StoredProjectRow project)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT INTO projects (project_id, code, name, description, project_email, project_phone, project_owner, department, is_disabled, is_soft_deleted, deleted_at_utc, scheduled_deletion_at_utc)
            VALUES ($project_id, $code, $name, $description, $project_email, $project_phone, $project_owner, $department, $is_disabled, $is_soft_deleted, $deleted_at_utc, $scheduled_deletion_at_utc)
            ON CONFLICT(project_id) DO UPDATE SET
                code = excluded.code,
                name = excluded.name,
                description = excluded.description,
                project_email = excluded.project_email,
                project_phone = excluded.project_phone,
                project_owner = excluded.project_owner,
                department = excluded.department,
                is_disabled = excluded.is_disabled,
                is_soft_deleted = excluded.is_soft_deleted,
                deleted_at_utc = excluded.deleted_at_utc,
                scheduled_deletion_at_utc = excluded.scheduled_deletion_at_utc;
            """;

        command.Parameters.AddWithValue("$project_id", project.ProjectId.ToString("D"));
        command.Parameters.AddWithValue("$code", project.Code);
        command.Parameters.AddWithValue("$name", project.Name);
        command.Parameters.AddWithValue("$description", project.Description);
        command.Parameters.AddWithValue("$project_email", project.ProjectEmail);
        command.Parameters.AddWithValue("$project_phone", project.ProjectPhone);
        command.Parameters.AddWithValue("$project_owner", project.ProjectOwner);
        command.Parameters.AddWithValue("$department", project.Department);
        command.Parameters.AddWithValue("$is_disabled", project.IsDisabled ? 1 : 0);
        command.Parameters.AddWithValue("$is_soft_deleted", project.IsSoftDeleted ? 1 : 0);
        command.Parameters.AddWithValue("$deleted_at_utc", project.DeletedAtUtc?.ToString("O") ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$scheduled_deletion_at_utc", project.ScheduledDeletionAtUtc?.ToString("O") ?? (object)DBNull.Value);
        command.ExecuteNonQuery();
    }

    public void RemoveProject(Guid projectId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.Parameters.AddWithValue("$project_id", projectId.ToString("D"));
        var deletionStage = "delete_audit_logs";
        try
        {
            command.CommandText = "DELETE FROM audit_logs WHERE project_id = $project_id;";
            command.ExecuteNonQuery();
            deletionStage = "delete_journal_entries";
            command.CommandText = "DELETE FROM journal_entries WHERE project_id = $project_id;";
            command.ExecuteNonQuery();
            deletionStage = "delete_project_groups";
            command.CommandText = "DELETE FROM project_groups WHERE project_id = $project_id;";
            command.ExecuteNonQuery();
            deletionStage = "delete_projects";
            command.CommandText = "DELETE FROM projects WHERE project_id = $project_id;";
            command.ExecuteNonQuery();
        }
        catch (SqliteException ex)
        {
            throw new InvalidOperationException($"Failed to remove project {projectId} from SQLite store at stage '{deletionStage}'.", ex);
        }
    }

    public void UpsertGroup(StoredGroupRow group)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT INTO groups_ref (group_id, name, description)
            VALUES ($group_id, $name, $description)
            ON CONFLICT(group_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description;
            """;

        command.Parameters.AddWithValue("$group_id", group.GroupId.ToString("D"));
        command.Parameters.AddWithValue("$name", group.Name);
        command.Parameters.AddWithValue("$description", group.Description);
        command.ExecuteNonQuery();
    }

    public void RemoveGroup(Guid groupId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            DELETE FROM user_groups
            WHERE group_id = $group_id;

            DELETE FROM project_groups
            WHERE group_id = $group_id;

            DELETE FROM groups_ref
            WHERE group_id = $group_id;
            """;

        command.Parameters.AddWithValue("$group_id", groupId.ToString("D"));
        command.ExecuteNonQuery();
    }

    public void RemoveUser(Guid userId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            DELETE FROM user_groups
            WHERE user_id = $user_id;

            DELETE FROM user_roles
            WHERE user_id = $user_id;

            DELETE FROM app_users
            WHERE user_id = $user_id;
            """;

        command.Parameters.AddWithValue("$user_id", userId.ToString("D"));
        command.ExecuteNonQuery();
    }

    public void AddUserRole(Guid userId, AppRole role)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT OR IGNORE INTO user_roles (user_id, role)
            VALUES ($user_id, $role);
            """;

        command.Parameters.AddWithValue("$user_id", userId.ToString("D"));
        command.Parameters.AddWithValue("$role", (int)role);
        command.ExecuteNonQuery();
    }

    public void RemoveUserRole(Guid userId, AppRole role)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            DELETE FROM user_roles
            WHERE user_id = $user_id
              AND role = $role;
            """;

        command.Parameters.AddWithValue("$user_id", userId.ToString("D"));
        command.Parameters.AddWithValue("$role", (int)role);
        command.ExecuteNonQuery();
    }

    public void AddUserToGroup(Guid userId, Guid groupId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT OR IGNORE INTO user_groups (user_id, group_id)
            VALUES ($user_id, $group_id);
            """;

        command.Parameters.AddWithValue("$user_id", userId.ToString("D"));
        command.Parameters.AddWithValue("$group_id", groupId.ToString("D"));
        command.ExecuteNonQuery();
    }

    public void RemoveUserFromGroup(Guid userId, Guid groupId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            DELETE FROM user_groups
            WHERE user_id = $user_id
              AND group_id = $group_id;
            """;

        command.Parameters.AddWithValue("$user_id", userId.ToString("D"));
        command.Parameters.AddWithValue("$group_id", groupId.ToString("D"));
        command.ExecuteNonQuery();
    }

    public void AddGroupToProject(Guid projectId, Guid groupId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT OR IGNORE INTO project_groups (project_id, group_id)
            VALUES ($project_id, $group_id);
            """;

        command.Parameters.AddWithValue("$project_id", projectId.ToString("D"));
        command.Parameters.AddWithValue("$group_id", groupId.ToString("D"));
        command.ExecuteNonQuery();
    }

    public void RemoveGroupFromProject(Guid projectId, Guid groupId)
    {
        Initialize();

        using var connection = OpenConnectionInternal();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            DELETE FROM project_groups
            WHERE project_id = $project_id
              AND group_id = $group_id;
            """;

        command.Parameters.AddWithValue("$project_id", projectId.ToString("D"));
        command.Parameters.AddWithValue("$group_id", groupId.ToString("D"));
        command.ExecuteNonQuery();
    }

    public void InsertAuditLog(AuditLogRecord record)
    {
        Initialize();
        using var connection = OpenConnectionInternal();
        WriteAuditLog(connection, null, record);
    }

    private void WriteAuditLog(SqliteConnection connection, SqliteTransaction? transaction, AuditLogRecord record)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            INSERT INTO audit_logs (
                audit_id, timestamp_utc, actor_user_id, actor_username, action,
                entity_type, entity_id, project_id, outcome, details_ciphertext, details_checksum
            ) VALUES (
                $audit_id, $timestamp_utc, $actor_user_id, $actor_username, $action,
                $entity_type, $entity_id, $project_id, $outcome, $details_ciphertext, $details_checksum
            );
            """;

        command.Parameters.AddWithValue("$audit_id", record.AuditId.ToString("D"));
        command.Parameters.AddWithValue("$timestamp_utc", record.TimestampUtc.ToUniversalTime().ToString("O"));
        command.Parameters.AddWithValue("$actor_user_id", record.ActorUserId?.ToString("D") ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$actor_username", record.ActorUsername);
        command.Parameters.AddWithValue("$action", (int)record.Action);
        command.Parameters.AddWithValue("$entity_type", (int)record.EntityType);
        command.Parameters.AddWithValue("$entity_id", record.EntityId ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$project_id", record.ProjectId?.ToString("D") ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$outcome", (int)record.Outcome);
        command.Parameters.AddWithValue("$details_ciphertext", record.DetailsCiphertext);
        command.Parameters.AddWithValue("$details_checksum", record.DetailsChecksum);
        command.ExecuteNonQuery();
    }

    private void BindJournalParameters(SqliteCommand command, JournalEntryRecord record)
    {
        command.Parameters.AddWithValue("$record_id", record.RecordId.ToString("D"));
        command.Parameters.AddWithValue("$project_id", record.ProjectId.ToString("D"));
        command.Parameters.AddWithValue("$created_at_utc", record.CreatedAtUtc.ToUniversalTime().ToString("O"));
        command.Parameters.AddWithValue("$created_by_user_id", record.CreatedByUserId.ToString("D"));
        command.Parameters.AddWithValue("$created_by_username", record.CreatedByUsername);
        command.Parameters.AddWithValue("$subject_ciphertext", record.SubjectCiphertext);
        command.Parameters.AddWithValue("$description_ciphertext", record.DescriptionCiphertext);
        command.Parameters.AddWithValue("$notes_ciphertext", record.NotesCiphertext);
        command.Parameters.AddWithValue("$result_ciphertext", record.ResultCiphertext);
        command.Parameters.AddWithValue("$subject_checksum", record.SubjectChecksum);
        command.Parameters.AddWithValue("$description_checksum", record.DescriptionChecksum);
        command.Parameters.AddWithValue("$notes_checksum", record.NotesChecksum);
        command.Parameters.AddWithValue("$result_checksum", record.ResultChecksum);
        command.Parameters.AddWithValue("$full_record_checksum", record.FullRecordChecksum);
        command.Parameters.AddWithValue("$is_soft_deleted", record.IsSoftDeleted ? 1 : 0);
        command.Parameters.AddWithValue("$deleted_at_utc", record.SoftDelete?.DeletedAtUtc.ToUniversalTime().ToString("O") ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$deleted_by_user_id", record.SoftDelete?.DeletedByUserId.ToString("D") ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$deleted_by_username", record.SoftDelete?.DeletedByUsername ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("$delete_reason", record.SoftDelete?.Reason ?? (object)DBNull.Value);
    }

    private static string ResolveProjectSortColumn(string? sortField)
        => (sortField ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "name" => "name",
            "projectemail" or "project_email" => "project_email",
            "projectphone" or "project_phone" => "project_phone",
            "projectowner" or "project_owner" => "project_owner",
            "department" => "department",
            _ => "code"
        };

    private static string ResolveUserSortColumn(string? sortField)
        => (sortField ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "displayname" or "display_name" => "display_name",
            _ => "username"
        };

    private static string ResolveGroupSortColumn(string? sortField)
        => (sortField ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "description" => "description",
            _ => "name"
        };

    private static string ResolveGroupAccessSortColumn(string? sortField)
        => (sortField ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "assigned" or "isassigned" or "is_assigned" => "is_assigned",
            _ => "g.name"
        };

    private static string ResolveGroupUserAccessSortColumn(string? sortField)
        => (sortField ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "assigned" or "isassigned" or "is_assigned" => "is_assigned",
            "username" => "u.username",
            _ => "u.display_name"
        };

    private static string EscapeLikeLikePattern(string value)
        => value
            .Replace(@"\", @"\\", StringComparison.Ordinal)
            .Replace("%", @"\%", StringComparison.Ordinal)
            .Replace("_", @"\_", StringComparison.Ordinal);

    private SqliteConnection OpenConnectionInternal()
    {
        for (var attempt = 1; attempt <= ConnectionOpenRetryCount; attempt++)
        {
            try
            {
                var connection = new SqliteConnection(_connectionString);
                connection.Open();

                using var pragma = connection.CreateCommand();
                pragma.CommandText =
                    $$"""
                    PRAGMA foreign_keys = ON;
                    PRAGMA journal_mode = WAL;
                    PRAGMA synchronous = NORMAL;
                    PRAGMA busy_timeout = {{SqliteBusyTimeoutMs}};
                    """;
                pragma.ExecuteNonQuery();

                return connection;
            }
            catch (SqliteException ex) when (attempt < ConnectionOpenRetryCount && IsTransientConnectionFailure(ex))
            {
                Thread.Sleep(attempt * 100);
            }
        }

        throw new InvalidOperationException("Failed to open SQLite connection after retry attempts.");
    }

    private void EnsureDatabaseDirectory()
    {
        var builder = new SqliteConnectionStringBuilder(_connectionString);
        if (string.IsNullOrWhiteSpace(builder.DataSource) || builder.DataSource == ":memory:")
        {
            return;
        }

        var fullPath = Path.GetFullPath(builder.DataSource);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }

    private static DateTime ParseUtc(string value)
        => DateTime.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();

    private static void EnsureAppUserColumns(SqliteConnection connection)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var pragma = connection.CreateCommand())
        {
            pragma.CommandText = "PRAGMA table_info(app_users);";
            using var reader = pragma.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(1))
                {
                    columns.Add(reader.GetString(1));
                }
            }
        }

        if (!columns.Contains("external_issuer"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE app_users ADD COLUMN external_issuer TEXT NULL;";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("external_subject"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE app_users ADD COLUMN external_subject TEXT NULL;";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("is_disabled"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE app_users ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0;";
            cmd.ExecuteNonQuery();
        }
    }

    private static void EnsureProjectColumns(SqliteConnection connection)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var pragma = connection.CreateCommand())
        {
            pragma.CommandText = "PRAGMA table_info(projects);";
            using var reader = pragma.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(1))
                {
                    columns.Add(reader.GetString(1));
                }
            }
        }

        if (!columns.Contains("project_email"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN project_email TEXT NOT NULL DEFAULT '';";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("project_phone"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN project_phone TEXT NOT NULL DEFAULT '';";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("project_owner"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN project_owner TEXT NOT NULL DEFAULT '';";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("department"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN department TEXT NOT NULL DEFAULT '';";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("is_disabled"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0;";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("is_soft_deleted"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN is_soft_deleted INTEGER NOT NULL DEFAULT 0;";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("deleted_at_utc"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN deleted_at_utc TEXT NULL;";
            cmd.ExecuteNonQuery();
        }

        if (!columns.Contains("scheduled_deletion_at_utc"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE projects ADD COLUMN scheduled_deletion_at_utc TEXT NULL;";
            cmd.ExecuteNonQuery();
        }
    }

    private static void EnsureGroupColumns(SqliteConnection connection)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var pragma = connection.CreateCommand())
        {
            pragma.CommandText = "PRAGMA table_info(groups_ref);";
            using var reader = pragma.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(1))
                {
                    columns.Add(reader.GetString(1));
                }
            }
        }

        if (!columns.Contains("description"))
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "ALTER TABLE groups_ref ADD COLUMN description TEXT NOT NULL DEFAULT '';";
            cmd.ExecuteNonQuery();
        }
    }

    private static void EnsureJournalEntrySchema(SqliteConnection connection)
    {
        var columns = GetTableColumns(connection, "journal_entries");
        if (columns.Count == 0 || (!columns.Contains("category_ciphertext") && !columns.Contains("category_checksum")))
        {
            return;
        }

        using var command = connection.CreateCommand();
        command.CommandText =
            """
            BEGIN TRANSACTION;

            CREATE TABLE IF NOT EXISTS journal_entries_v2 (
                record_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                created_by_user_id TEXT NOT NULL,
                created_by_username TEXT NOT NULL,
                subject_ciphertext TEXT NOT NULL,
                description_ciphertext TEXT NOT NULL,
                notes_ciphertext TEXT NOT NULL,
                result_ciphertext TEXT NOT NULL,
                subject_checksum TEXT NOT NULL,
                description_checksum TEXT NOT NULL,
                notes_checksum TEXT NOT NULL,
                result_checksum TEXT NOT NULL,
                full_record_checksum TEXT NOT NULL,
                is_soft_deleted INTEGER NOT NULL DEFAULT 0,
                deleted_at_utc TEXT NULL,
                deleted_by_user_id TEXT NULL,
                deleted_by_username TEXT NULL,
                delete_reason TEXT NULL,
                FOREIGN KEY (project_id) REFERENCES projects(project_id),
                FOREIGN KEY (created_by_user_id) REFERENCES app_users(user_id)
            );

            INSERT INTO journal_entries_v2 (
                record_id, project_id, created_at_utc, created_by_user_id, created_by_username,
                subject_ciphertext, description_ciphertext, notes_ciphertext, result_ciphertext,
                subject_checksum, description_checksum, notes_checksum, result_checksum,
                full_record_checksum, is_soft_deleted, deleted_at_utc, deleted_by_user_id, deleted_by_username, delete_reason
            )
            SELECT
                record_id, project_id, created_at_utc, created_by_user_id, created_by_username,
                subject_ciphertext, description_ciphertext, notes_ciphertext, result_ciphertext,
                subject_checksum, description_checksum, notes_checksum, result_checksum,
                full_record_checksum, is_soft_deleted, deleted_at_utc, deleted_by_user_id, deleted_by_username, delete_reason
            FROM journal_entries;

            DROP TABLE journal_entries;
            ALTER TABLE journal_entries_v2 RENAME TO journal_entries;
            CREATE INDEX IF NOT EXISTS ix_journal_entries_created_at_utc ON journal_entries(created_at_utc);

            COMMIT;
            """;
        command.ExecuteNonQuery();
    }

    private static HashSet<string> GetTableColumns(SqliteConnection connection, string tableName)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var pragma = connection.CreateCommand();
        pragma.CommandText = $"PRAGMA table_info({tableName});";
        using var reader = pragma.ExecuteReader();
        while (reader.Read())
        {
            if (!reader.IsDBNull(1))
            {
                columns.Add(reader.GetString(1));
            }
        }

        return columns;
    }

    private static bool IsTransientConnectionFailure(SqliteException ex)
        => ex.SqliteErrorCode is 5 or 6 or 261;
}
