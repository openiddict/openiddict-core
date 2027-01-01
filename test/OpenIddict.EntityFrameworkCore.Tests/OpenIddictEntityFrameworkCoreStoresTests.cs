/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.EntityFrameworkCore.Models;
using Xunit;

namespace OpenIddict.EntityFrameworkCore.Tests;

public class OpenIddictEntityFrameworkCoreStoresTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteAsync_SessionIsRemovedWithAttachedTokens(bool disableBulkOperations)
    {
        // Arrange
        await using var database = await TestDatabase.CreateAsync(disableBulkOperations);

        // Act
        await database.ExecuteAsync(async (provider, context) =>
        {
            var store = provider.GetRequiredService<IOpenIddictSessionStore<OpenIddictEntityFrameworkCoreSession>>();
            var session = await context.Set<OpenIddictEntityFrameworkCoreSession>().SingleAsync(session => session.Id == "session");

            await store.DeleteAsync(session, CancellationToken.None);
        });

        // Assert
        Assert.Equal(["application", "other_application"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreApplication>());
        Assert.Equal(["authorization", "other_authorization"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreAuthorization>());
        Assert.Equal(["other_session"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreSession>());
        Assert.Equal(["authorization_token", "other_token"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreToken>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteAsync_AuthorizationIsRemovedWithAttachedSessionsAndTokens(bool disableBulkOperations)
    {
        // Arrange
        await using var database = await TestDatabase.CreateAsync(disableBulkOperations);

        // Act
        await database.ExecuteAsync(async (provider, context) =>
        {
            var store = provider.GetRequiredService<IOpenIddictAuthorizationStore<OpenIddictEntityFrameworkCoreAuthorization>>();
            var authorization = await context.Set<OpenIddictEntityFrameworkCoreAuthorization>().SingleAsync(authorization => authorization.Id == "authorization");

            await store.DeleteAsync(authorization, CancellationToken.None);
        });

        // Assert
        Assert.Equal(["application", "other_application"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreApplication>());
        Assert.Equal(["other_authorization"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreAuthorization>());
        Assert.Equal(["other_session"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreSession>());
        Assert.Equal(["other_token"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreToken>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteAsync_ApplicationIsRemovedWithAttachedEntries(bool disableBulkOperations)
    {
        // Arrange
        await using var database = await TestDatabase.CreateAsync(disableBulkOperations);

        // Act
        await database.ExecuteAsync(async (provider, context) =>
        {
            var store = provider.GetRequiredService<IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication>>();
            var application = await context.Set<OpenIddictEntityFrameworkCoreApplication>().SingleAsync(application => application.Id == "application");

            await store.DeleteAsync(application, CancellationToken.None);
        });

        // Assert
        Assert.Equal(["other_application"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreApplication>());
        Assert.Equal(["other_authorization"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreAuthorization>());
        Assert.Equal(["other_session"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreSession>());
        Assert.Equal(["other_token"], await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreToken>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PruneAsync_AuthorizationsAttachedToSessionsAreNotRemoved(bool disableBulkOperations)
    {
        // Arrange
        await using var database = await TestDatabase.CreateAsync(disableBulkOperations);

        await database.ExecuteAsync(async (provider, context) =>
        {
            context.AddRange(
                new OpenIddictEntityFrameworkCoreAuthorization
                {
                    CreationDate = new DateTime(2020, 01, 01, 0, 0, 0, DateTimeKind.Utc),
                    Id = "orphaned_authorization",
                    Status = Statuses.Valid,
                    Type = AuthorizationTypes.AdHoc
                },
                new OpenIddictEntityFrameworkCoreSession
                {
                    Authorization = new OpenIddictEntityFrameworkCoreAuthorization
                    {
                        CreationDate = new DateTime(2020, 01, 01, 0, 0, 0, DateTimeKind.Utc),
                        Id = "session_authorization",
                        Status = Statuses.Valid,
                        Type = AuthorizationTypes.AdHoc
                    },
                    CreationDate = new DateTime(2020, 01, 01, 0, 0, 0, DateTimeKind.Utc),
                    Id = "valid_session",
                    Status = Statuses.Valid
                });

            await context.SaveChangesAsync();
        });

        // Act
        var count = 0L;
        await database.ExecuteAsync(async (provider, context) =>
        {
            var store = provider.GetRequiredService<IOpenIddictAuthorizationStore<OpenIddictEntityFrameworkCoreAuthorization>>();
            count = await store.PruneAsync(new DateTimeOffset(2021, 01, 01, 0, 0, 0, TimeSpan.Zero), CancellationToken.None);
        });

        // Assert
        Assert.Equal(1, count);
        Assert.Equal(["authorization", "other_authorization", "session_authorization"],
            await database.GetIdentifiersAsync<OpenIddictEntityFrameworkCoreAuthorization>());
    }

    private sealed class TestDatabase(SqliteConnection connection, ServiceProvider provider) : IAsyncDisposable
    {
        public static async Task<TestDatabase> CreateAsync(bool disableBulkOperations)
        {
            // Note: the in-memory database is preserved until the connection is closed.
            var connection = new SqliteConnection("DataSource=:memory:");
            await connection.OpenAsync();

            var services = new ServiceCollection();
            services.AddDbContext<DbContext>(options => options.UseSqlite(connection).UseOpenIddict());
            services.AddOpenIddict()
                .AddCore()
                .UseEntityFrameworkCore(options =>
                {
                    options.UseDbContext<DbContext>();

                    if (disableBulkOperations)
                    {
                        options.DisableBulkOperations();
                    }
                });

            var database = new TestDatabase(connection, services.BuildServiceProvider());

            await database.ExecuteAsync(async (provider, context) =>
            {
                await context.Database.EnsureCreatedAsync();

                foreach (var prefix in new[] { string.Empty, "other_" })
                {
                    var application = new OpenIddictEntityFrameworkCoreApplication
                    {
                        ClientId = prefix + "client",
                        Id = prefix + "application"
                    };

                    var authorization = new OpenIddictEntityFrameworkCoreAuthorization
                    {
                        Application = application,
                        Id = prefix + "authorization",
                        Status = Statuses.Valid,
                        Type = AuthorizationTypes.Permanent
                    };

                    var session = new OpenIddictEntityFrameworkCoreSession
                    {
                        Application = application,
                        Authorization = authorization,
                        Id = prefix + "session",
                        Status = Statuses.Valid
                    };

                    // Note: tokens are typically attached to both an authorization and a session.
                    context.Add(new OpenIddictEntityFrameworkCoreToken
                    {
                        Application = application,
                        Authorization = authorization,
                        Id = prefix + "token",
                        Session = session,
                        Status = Statuses.Valid
                    });

                    if (prefix.Length is 0)
                    {
                        context.Add(new OpenIddictEntityFrameworkCoreToken
                        {
                            Application = application,
                            Authorization = authorization,
                            Id = "authorization_token",
                            Status = Statuses.Valid
                        });

                        context.Add(new OpenIddictEntityFrameworkCoreToken
                        {
                            Application = application,
                            Id = "session_token",
                            Session = session,
                            Status = Statuses.Valid
                        });
                    }
                }

                await context.SaveChangesAsync();
            });

            return database;
        }

        public async Task ExecuteAsync(Func<IServiceProvider, DbContext, Task> action)
        {
            await using var scope = provider.CreateAsyncScope();

            await action(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<DbContext>());
        }

        public async Task<List<string?>> GetIdentifiersAsync<TEntity>() where TEntity : class
        {
            await using var scope = provider.CreateAsyncScope();

            return await scope.ServiceProvider.GetRequiredService<DbContext>().Set<TEntity>()
                .Select(entity => EF.Property<string?>(entity, "Id"))
                .OrderBy(identifier => identifier)
                .ToListAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await provider.DisposeAsync();
            await connection.DisposeAsync();
        }
    }
}
