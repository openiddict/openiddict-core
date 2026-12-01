/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Immutable;
using System.ComponentModel;
using System.Data;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictExceptions;

namespace OpenIddict.EntityFrameworkCore;

/// <summary>
/// Provides methods allowing to manage the authorizations stored in a database.
/// </summary>
public class OpenIddictEntityFrameworkCoreAuthorizationStore :
    OpenIddictEntityFrameworkCoreAuthorizationStore<OpenIddictEntityFrameworkCoreAuthorization,
                                                    OpenIddictEntityFrameworkCoreApplication,
                                                    OpenIddictEntityFrameworkCoreToken, string>
{
    public OpenIddictEntityFrameworkCoreAuthorizationStore(
        IMemoryCache cache,
        IOpenIddictEntityFrameworkCoreContext context,
        IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
        : base(cache, context, options)
    {
    }
}

/// <summary>
/// Provides methods allowing to manage the authorizations stored in a database.
/// </summary>
/// <typeparam name="TKey">The type of the entity primary keys.</typeparam>
public class OpenIddictEntityFrameworkCoreAuthorizationStore<
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TKey> :
    OpenIddictEntityFrameworkCoreAuthorizationStore<OpenIddictEntityFrameworkCoreAuthorization<TKey>,
                                                    OpenIddictEntityFrameworkCoreApplication<TKey>,
                                                    OpenIddictEntityFrameworkCoreToken<TKey>, TKey>
    where TKey : notnull, IEquatable<TKey>
{
    public OpenIddictEntityFrameworkCoreAuthorizationStore(
        IMemoryCache cache,
        IOpenIddictEntityFrameworkCoreContext context,
        IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
        : base(cache, context, options)
    {
    }
}

/// <summary>
/// Provides methods allowing to manage the authorizations stored in a database.
/// </summary>
/// <typeparam name="TAuthorization">The type of the Authorization entity.</typeparam>
/// <typeparam name="TApplication">The type of the Application entity.</typeparam>
/// <typeparam name="TToken">The type of the Token entity.</typeparam>
/// <typeparam name="TKey">The type of the entity primary keys.</typeparam>
public class OpenIddictEntityFrameworkCoreAuthorizationStore<
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TAuthorization,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TApplication,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TToken,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TKey> : IOpenIddictAuthorizationStore<TAuthorization>
    where TAuthorization : OpenIddictEntityFrameworkCoreAuthorization<TKey, TApplication, TToken>
    where TApplication : OpenIddictEntityFrameworkCoreApplication<TKey, TAuthorization, TToken>
    where TToken : OpenIddictEntityFrameworkCoreToken<TKey, TApplication, TAuthorization>
    where TKey : notnull, IEquatable<TKey>
{
    public OpenIddictEntityFrameworkCoreAuthorizationStore(
        IMemoryCache cache,
        IOpenIddictEntityFrameworkCoreContext context,
        IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
    {
        Cache = cache ?? throw new ArgumentNullException(nameof(cache));
        Context = context ?? throw new ArgumentNullException(nameof(context));
        Options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// Gets the memory cache associated with the current store.
    /// </summary>
    protected IMemoryCache Cache { get; }

    /// <summary>
    /// Gets the database context associated with the current store.
    /// </summary>
    protected IOpenIddictEntityFrameworkCoreContext Context { get; }

    /// <summary>
    /// Gets the options associated with the current store.
    /// </summary>
    protected IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> Options { get; }

    /// <inheritdoc/>
    public virtual async ValueTask<long> CountAsync(CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        return await context.Set<TAuthorization>().LongCountAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> CountAsync<TResult>(Func<IQueryable<TAuthorization>, IQueryable<TResult>> query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);

        var context = await Context.GetDbContextAsync(cancellationToken);

        return await query(context.Set<TAuthorization>()).LongCountAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public virtual async ValueTask CreateAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        var context = await Context.GetDbContextAsync(cancellationToken);

        context.Add(authorization);

        await context.SaveChangesAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public virtual async ValueTask DeleteAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        var context = await Context.GetDbContextAsync(cancellationToken);

#if SUPPORTS_BULK_DBSET_OPERATIONS
        if (!Options.CurrentValue.DisableBulkOperations)
        {
            var strategy = context.Database.CreateExecutionStrategy();
            await strategy.ExecuteAsync(async () =>
            {
                // To prevent an SQL exception from being thrown if a new associated entity is
                // created after the existing entries have been listed, the following logic is
                // executed in a serializable transaction, that will lock the affected tables.
                using var transaction = await context.CreateTransactionAsync(IsolationLevel.Serializable, cancellationToken);

                // Remove all the tokens associated with the authorization.
                await (from token in context.Set<TToken>().AsTracking()
                       where token.Authorization!.Id!.Equals(authorization.Id)
                       select token).ExecuteDeleteAsync(cancellationToken);

                // Note: calling DbContext.SaveChangesAsync() is not necessary
                // with bulk delete operations as they are executed immediately.

                context.Remove(authorization);

                try
                {
                    await context.SaveChangesAsync(cancellationToken);
                    transaction?.Commit();
                }

                catch (DbUpdateConcurrencyException exception)
                {
                    // Reset the state of the entity to prevents future calls to SaveChangesAsync() from failing.
                    context.Entry(authorization).State = EntityState.Unchanged;

                    throw new ConcurrencyException(SR.GetResourceString(SR.ID0241), exception);
                }
            });
        }

        else
#endif
        {
            // Note: due to a bug in Entity Framework Core's query visitor, the tokens can't be
            // filtered using token.Application.Id.Equals(key). To work around this issue,
            // this local method uses an explicit join before applying the equality check.
            // See https://github.com/openiddict/openiddict-core/issues/499 for more information.

            Task<List<TToken>> ListTokensAsync()
                => (from token in context.Set<TToken>().AsTracking()
                    join element in context.Set<TAuthorization>().AsTracking() on token.Authorization!.Id equals element.Id
                    where element.Id!.Equals(authorization.Id)
                    select token).ToListAsync(cancellationToken);

            var strategy = context.Database.CreateExecutionStrategy();
            await strategy.ExecuteAsync(async () =>
            {
                // To prevent an SQL exception from being thrown if a new associated entity is
                // created after the existing entries have been listed, the following logic is
                // executed in a serializable transaction, that will lock the affected tables.
                using var transaction = await context.CreateTransactionAsync(IsolationLevel.Serializable, cancellationToken);

                // Remove all the tokens associated with the authorization.
                var tokens = await ListTokensAsync();
                foreach (var token in tokens)
                {
                    context.Remove(token);
                }

                context.Remove(authorization);

                try
                {
                    await context.SaveChangesAsync(cancellationToken);
                    transaction?.Commit();
                }

                catch (DbUpdateConcurrencyException exception)
                {
                    // Reset the state of the entity to prevents future calls to SaveChangesAsync() from failing.
                    context.Entry(authorization).State = EntityState.Unchanged;

                    foreach (var token in tokens)
                    {
                        context.Entry(token).State = EntityState.Unchanged;
                    }

                    throw new ConcurrencyException(SR.GetResourceString(SR.ID0241), exception);
                }
            });
        }
    }

    /// <inheritdoc/>
    public virtual async IAsyncEnumerable<TAuthorization> FindAsync(
        string? subject, string? client,
        string? status, string? type,
        ImmutableArray<string>? scopes, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        IQueryable<TAuthorization> query = context.Set<TAuthorization>().Include(authorization => authorization.Application).AsTracking();

        if (!string.IsNullOrEmpty(subject))
        {
            query = query.Where(authorization => authorization.Subject == subject);
        }

        if (!string.IsNullOrEmpty(client))
        {
            // Note: due to a bug in Entity Framework Core's query visitor, the authorizations
            // can't be filtered using authorization.Application.Id.Equals(key). To work around
            // this issue, this query uses use an explicit join to apply the equality check.
            //
            // See https://github.com/openiddict/openiddict-core/issues/499 for more information.
            var key = ConvertIdentifierFromString(client);

            query = from authorization in query
                    join application in context.Set<TApplication>().AsTracking() on authorization.Application!.Id equals application.Id
                    where application.Id!.Equals(key)
                    select authorization;
        }

        if (!string.IsNullOrEmpty(status))
        {
            query = query.Where(authorization => authorization.Status == status);
        }

        if (!string.IsNullOrEmpty(type))
        {
            query = query.Where(authorization => authorization.Type == type);
        }

        await foreach (var authorization in query.AsAsyncEnumerable(cancellationToken))
        {
            if (scopes is null || (await GetScopesAsync(authorization, cancellationToken))
                .ToHashSet(StringComparer.Ordinal)
                .IsSupersetOf(scopes))
            {
                yield return authorization;
            }
        }
    }

    /// <inheritdoc/>
    public virtual IAsyncEnumerable<TAuthorization> FindByApplicationIdAsync(string identifier, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(identifier);

        return ExecuteAsync(cancellationToken);

        async IAsyncEnumerable<TAuthorization> ExecuteAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            var context = await Context.GetDbContextAsync(cancellationToken);
            var key = ConvertIdentifierFromString(identifier);

            // Note: due to a bug in Entity Framework Core's query visitor, the authorizations
            // can't be filtered using authorization.Application.Id.Equals(key). To work around
            // this issue, this query uses use an explicit join to apply the equality check.
            //
            // See https://github.com/openiddict/openiddict-core/issues/499 for more information.

            await foreach (var authorization in
                (from authorization in context.Set<TAuthorization>().Include(authorization => authorization.Application).AsTracking()
                 join application in context.Set<TApplication>().AsTracking() on authorization.Application!.Id equals application.Id
                 where application.Id!.Equals(key)
                 select authorization).AsAsyncEnumerable(cancellationToken))
            {
                yield return authorization;
            }
        }
    }

    /// <inheritdoc/>
    public virtual async ValueTask<TAuthorization?> FindByIdAsync(string identifier, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(identifier);

        var context = await Context.GetDbContextAsync(cancellationToken);
        var key = ConvertIdentifierFromString(identifier);

        return GetTrackedEntity() is TAuthorization authorization ? authorization : await QueryAsync();

        TAuthorization? GetTrackedEntity() =>
            (from entry in context.ChangeTracker.Entries<TAuthorization>()
             where entry.Entity.Id is TKey identifier && identifier.Equals(key)
             select entry.Entity).FirstOrDefault();

        Task<TAuthorization?> QueryAsync() =>
            (from authorization in context.Set<TAuthorization>().Include(authorization => authorization.Application).AsTracking()
             where authorization.Id!.Equals(key)
             select authorization).FirstOrDefaultAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public virtual IAsyncEnumerable<TAuthorization> FindBySubjectAsync(string subject, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(subject);

        return ExecuteAsync(cancellationToken);

        async IAsyncEnumerable<TAuthorization> ExecuteAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            var context = await Context.GetDbContextAsync(cancellationToken);

            await foreach (var authorization in
                (from authorization in context.Set<TAuthorization>().Include(authorization => authorization.Application).AsTracking()
                 where authorization.Subject == subject
                 select authorization).AsAsyncEnumerable(cancellationToken))
            {
                yield return authorization;
            }
        }
    }

    /// <inheritdoc/>
    public virtual async ValueTask<string?> GetApplicationIdAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        var context = await Context.GetDbContextAsync(cancellationToken);

        // If the application is not attached to the authorization, try to load it manually.
        if (authorization.Application is null)
        {
            var reference = context.Entry(authorization).Reference(entry => entry.Application);
            if (reference.EntityEntry.State is EntityState.Detached)
            {
                return null;
            }

            await reference.LoadAsync(cancellationToken);
        }

        if (authorization.Application is null)
        {
            return null;
        }

        return ConvertIdentifierToString(authorization.Application.Id);
    }

    /// <inheritdoc/>
    public virtual async ValueTask<TResult?> GetAsync<TState, TResult>(
        Func<IQueryable<TAuthorization>, TState, IQueryable<TResult>> query,
        TState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);

        var context = await Context.GetDbContextAsync(cancellationToken);

        return await query(
            context.Set<TAuthorization>().Include(authorization => authorization.Application)
                          .AsTracking(), state).FirstOrDefaultAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public virtual ValueTask<DateTimeOffset?> GetCreationDateAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        if (authorization.CreationDate is null)
        {
            return new(result: null);
        }

        return new(DateTime.SpecifyKind(authorization.CreationDate.Value, DateTimeKind.Utc));
    }

    /// <inheritdoc/>
    public virtual ValueTask<string?> GetIdAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        return new(ConvertIdentifierToString(authorization.Id));
    }

    /// <inheritdoc/>
    public virtual ValueTask<ImmutableDictionary<string, JsonElement>> GetPropertiesAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        if (string.IsNullOrEmpty(authorization.Properties))
        {
            return new(ImmutableDictionary.Create<string, JsonElement>());
        }

        // Note: parsing the stringified properties is an expensive operation.
        // To mitigate that, the resulting object is stored in the memory cache.
        var key = string.Concat("68056e1a-dbcf-412b-9a6a-d791c7dbe726", "\x1e", authorization.Properties);
        var properties = Cache.GetOrCreate(key, entry =>
        {
            entry.SetPriority(CacheItemPriority.High)
                 .SetSlidingExpiration(TimeSpan.FromMinutes(1));

            using var document = JsonDocument.Parse(authorization.Properties);
            var builder = ImmutableDictionary.CreateBuilder<string, JsonElement>();

            foreach (var property in document.RootElement.EnumerateObject())
            {
                builder[property.Name] = property.Value.Clone();
            }

            return builder.ToImmutable();
        })!;

        return new(properties);
    }

    /// <inheritdoc/>
    public virtual ValueTask<ImmutableArray<string>> GetScopesAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        if (string.IsNullOrEmpty(authorization.Scopes))
        {
            return new([]);
        }

        // Note: parsing the stringified scopes is an expensive operation.
        // To mitigate that, the resulting array is stored in the memory cache.
        var key = string.Concat("2ba4ab0f-e2ec-4d48-b3bd-28e2bb660c75", "\x1e", authorization.Scopes);
        var scopes = Cache.GetOrCreate(key, entry =>
        {
            entry.SetPriority(CacheItemPriority.High)
                 .SetSlidingExpiration(TimeSpan.FromMinutes(1));

            using var document = JsonDocument.Parse(authorization.Scopes);
            var builder = ImmutableArray.CreateBuilder<string>(document.RootElement.GetArrayLength());

            foreach (var element in document.RootElement.EnumerateArray())
            {
                var value = element.GetString();
                if (string.IsNullOrEmpty(value))
                {
                    continue;
                }

                builder.Add(value);
            }

            return builder.ToImmutable();
        });

        return new(scopes);
    }

    /// <inheritdoc/>
    public virtual ValueTask<string?> GetStatusAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        return new(authorization.Status);
    }

    /// <inheritdoc/>
    public virtual ValueTask<string?> GetSubjectAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        return new(authorization.Subject);
    }

    /// <inheritdoc/>
    public virtual ValueTask<string?> GetTypeAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        return new(authorization.Type);
    }

    /// <inheritdoc/>
    public virtual ValueTask<TAuthorization> InstantiateAsync(CancellationToken cancellationToken)
    {
        try
        {
            return new(Activator.CreateInstance<TAuthorization>());
        }

        catch (MemberAccessException exception)
        {
            return new(Task.FromException<TAuthorization>(
                new InvalidOperationException(SR.GetResourceString(SR.ID0242), exception)));
        }
    }

    /// <inheritdoc/>
    public virtual async IAsyncEnumerable<TAuthorization> ListAsync(int? count, int? offset,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        var query = context.Set<TAuthorization>()
                           .Include(authorization => authorization.Application)
                           .OrderBy(authorization => authorization.Id!)
                           .AsTracking();

        if (offset.HasValue)
        {
            query = query.Skip(offset.Value);
        }

        if (count.HasValue)
        {
            query = query.Take(count.Value);
        }

        await foreach (var authorization in query.AsAsyncEnumerable(cancellationToken))
        {
            yield return authorization;
        }
    }

    /// <inheritdoc/>
    public virtual IAsyncEnumerable<TResult> ListAsync<TState, TResult>(
        Func<IQueryable<TAuthorization>, TState, IQueryable<TResult>> query,
        TState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);

        return ExecuteAsync(cancellationToken);

        async IAsyncEnumerable<TResult> ExecuteAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            var context = await Context.GetDbContextAsync(cancellationToken);

            await foreach (var authorization in query(
                context.Set<TAuthorization>()
                       .Include(authorization => authorization.Application)
                       .AsTracking(), state).AsAsyncEnumerable(cancellationToken))
            {
                yield return authorization;
            }
        }
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> PruneAsync(DateTimeOffset threshold, CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        List<Exception>? exceptions = null;

        var result = 0L;

        // Note: the Oracle MySQL provider doesn't support DateTimeOffset and is unable
        // to create a SQL query with an expression calling DateTimeOffset.UtcDateTime.
        // To work around this limitation, the threshold represented as a DateTimeOffset
        // instance is manually converted to a UTC DateTime instance outside the query.
        var date = threshold.UtcDateTime;

        // Note: to avoid sending too many queries, the maximum number of elements
        // that can be removed by a single call to PruneAsync() is deliberately limited.
        for (var index = 0; index < 1_000; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();

#if SUPPORTS_BULK_DBSET_OPERATIONS
            if (!Options.CurrentValue.DisableBulkOperations)
            {
                try
                {
                    var count = await
                        (from authorization in context.Set<TAuthorization>()
                         where authorization.CreationDate < date
                         where authorization.Status != Statuses.Valid || authorization.Type == AuthorizationTypes.AdHoc
                         where !authorization.Tokens.Any()
                         orderby authorization.Id
                         select authorization).Take(1_000).ExecuteDeleteAsync(cancellationToken);

                    if (count is 0)
                    {
                        break;
                    }

                    // Note: calling DbContext.SaveChangesAsync() is not necessary
                    // with bulk delete operations as they are executed immediately.

                    result += count;
                }

                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
                {
                    exceptions ??= new List<Exception>(capacity: 1);
                    exceptions.Add(exception);
                }
            }

            else
#endif
            {
                var strategy = context.Database.CreateExecutionStrategy();
                var count = await strategy.ExecuteAsync(async () =>
                {
                    // To prevent concurrency exceptions from being thrown if an entry is modified
                    // after it was retrieved from the database, the following logic is executed in
                    // a repeatable read transaction, that will put a lock on the retrieved entries
                    // and thus prevent them from being concurrently modified outside this block.
                    using var transaction = await context.CreateTransactionAsync(IsolationLevel.RepeatableRead, cancellationToken);

                    var authorizations = await
                        (from authorization in context.Set<TAuthorization>().Include(authorization => authorization.Tokens).AsTracking()
                         where authorization.CreationDate < date
                         where authorization.Status != Statuses.Valid || authorization.Type == AuthorizationTypes.AdHoc
                         where !authorization.Tokens.Any()
                         orderby authorization.Id
                         select authorization).Take(1_000).ToListAsync(cancellationToken);

                    if (authorizations.Count is not 0)
                    {
                        // Note: new tokens may be attached after the authorizations were retrieved
                        // from the database since the transaction level is deliberately limited to
                        // repeatable read instead of serializable for performance reasons). In this
                        // case, the operation will fail, which is considered an acceptable risk.
                        context.RemoveRange(authorizations);

                        try
                        {
                            await context.SaveChangesAsync(cancellationToken);
                            transaction?.Commit();
                        }

                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            throw;
                        }

                        catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
                        {
                            exceptions ??= [];
                            exceptions.Add(exception);
                        }
                    }

                    return authorizations.Count;
                });

                if (count is 0)
                {
                    break;
                }

                result += count;
            }
        }

        if (exceptions is not null)
        {
            throw new AggregateException(SR.GetResourceString(SR.ID0243), exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> RevokeAsync(string? subject, string? client, string? status, string? type, CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        IQueryable<TAuthorization> query = Options.CurrentValue.DisableBulkOperations ?
            context.Set<TAuthorization>().Include(authorization => authorization.Application).AsTracking() :
            context.Set<TAuthorization>();

        if (!string.IsNullOrEmpty(subject))
        {
            query = query.Where(authorization => authorization.Subject == subject);
        }

        if (!string.IsNullOrEmpty(client))
        {
            // Note: due to a bug in Entity Framework Core's query visitor, the authorizations
            // can't be filtered using authorization.Application.Id.Equals(key). To work around
            // this issue, this query uses use an explicit join to apply the equality check.
            //
            // See https://github.com/openiddict/openiddict-core/issues/499 for more information.
            var key = ConvertIdentifierFromString(client);

            query = from authorization in query
                    join application in context.Set<TApplication>().AsTracking() on authorization.Application!.Id equals application.Id
                    where application.Id!.Equals(key)
                    select authorization;
        }

        if (!string.IsNullOrEmpty(status))
        {
            query = query.Where(authorization => authorization.Status == status);
        }

        if (!string.IsNullOrEmpty(type))
        {
            query = query.Where(authorization => authorization.Type == type);
        }

#if SUPPORTS_BULK_DBSET_OPERATIONS
        if (!Options.CurrentValue.DisableBulkOperations)
        {
            // Note: on Entity Framework Core <10.0, the ExecuteUpdateAsync() method takes an
            // expression tree as an argument, which requires that all methods called in the lambda
            // be supported by the database provider: since Guid.NewGuid().ToString() is not recognized
            // by the SQLite provider, the concurrency token must be generated outside of the lambda.

            var concurrencyToken = Guid.NewGuid().ToString();

            return await query.ExecuteUpdateAsync(entity => entity
                .SetProperty(authorization => authorization.Status, Statuses.Revoked)
                .SetProperty(authorization => authorization.ConcurrencyToken, concurrencyToken), cancellationToken);

            // Note: calling DbContext.SaveChangesAsync() is not necessary
            // with bulk update operations as they are executed immediately.
        }
#endif
        List<Exception>? exceptions = null;

        var result = 0L;

        // Note: due to a bug in Entity Framework Core's query visitor, the authorizations
        // can't be filtered using authorization.Application.Id.Equals(key). To work around
        // this issue, this query uses use an explicit join to apply the equality check.
        //
        // See https://github.com/openiddict/openiddict-core/issues/499 for more information.

        foreach (var authorization in await query.ToListAsync(cancellationToken))
        {
            authorization.Status = Statuses.Revoked;
            authorization.ConcurrencyToken = Guid.NewGuid().ToString();

            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }

            catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
            {
                // Reset the state of the entity to prevents future calls to SaveChangesAsync() from failing.
                context.Entry(authorization).State = EntityState.Unchanged;

                exceptions ??= [];
                exceptions.Add(exception);

                continue;
            }

            result++;
        }

        if (exceptions is not null)
        {
            throw new AggregateException(SR.GetResourceString(SR.ID0249), exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> RevokeByApplicationIdAsync(string identifier, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(identifier);

        var context = await Context.GetDbContextAsync(cancellationToken);
        var key = ConvertIdentifierFromString(identifier);

#if SUPPORTS_BULK_DBSET_OPERATIONS
        if (!Options.CurrentValue.DisableBulkOperations)
        {
            // Note: on Entity Framework Core <10.0, the ExecuteUpdateAsync() method takes an
            // expression tree as an argument, which requires that all methods called in the lambda
            // be supported by the database provider: since Guid.NewGuid().ToString() is not recognized
            // by the SQLite provider, the concurrency token must be generated outside of the lambda.

            var concurrencyToken = Guid.NewGuid().ToString();

            return await (
                from authorization in context.Set<TAuthorization>()
                where authorization.Application!.Id!.Equals(key)
                select authorization).ExecuteUpdateAsync(entity => entity
                    .SetProperty(authorization => authorization.Status, Statuses.Revoked)
                    .SetProperty(authorization => authorization.ConcurrencyToken, concurrencyToken), cancellationToken);

            // Note: calling DbContext.SaveChangesAsync() is not necessary
            // with bulk update operations as they are executed immediately.
        }
#endif
        List<Exception>? exceptions = null;

        var result = 0L;

        // Note: due to a bug in Entity Framework Core's query visitor, the authorizations
        // can't be filtered using authorization.Application.Id.Equals(key). To work around
        // this issue, this query uses use an explicit join to apply the equality check.
        //
        // See https://github.com/openiddict/openiddict-core/issues/499 for more information.

        foreach (var authorization in await (from authorization in context.Set<TAuthorization>().Include(authorization => authorization.Application).AsTracking()
                                             join application in context.Set<TApplication>().AsTracking() on authorization.Application!.Id equals application.Id
                                             where application.Id!.Equals(key)
                                             select authorization).ToListAsync(cancellationToken))
        {
            authorization.Status = Statuses.Revoked;
            authorization.ConcurrencyToken = Guid.NewGuid().ToString();

            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }

            catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
            {
                // Reset the state of the entity to prevents future calls to SaveChangesAsync() from failing.
                context.Entry(authorization).State = EntityState.Unchanged;

                exceptions ??= [];
                exceptions.Add(exception);

                continue;
            }

            result++;
        }

        if (exceptions is not null)
        {
            throw new AggregateException(SR.GetResourceString(SR.ID0249), exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> RevokeBySubjectAsync(string subject, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(subject);

        var context = await Context.GetDbContextAsync(cancellationToken);

#if SUPPORTS_BULK_DBSET_OPERATIONS
        if (!Options.CurrentValue.DisableBulkOperations)
        {
            // Note: on Entity Framework Core <10.0, the ExecuteUpdateAsync() method takes an
            // expression tree as an argument, which requires that all methods called in the lambda
            // be supported by the database provider: since Guid.NewGuid().ToString() is not recognized
            // by the SQLite provider, the concurrency token must be generated outside of the lambda.

            var concurrencyToken = Guid.NewGuid().ToString();

            return await (
                from authorization in context.Set<TAuthorization>()
                where authorization.Subject == subject
                select authorization).ExecuteUpdateAsync(entity => entity
                    .SetProperty(authorization => authorization.Status, Statuses.Revoked)
                    .SetProperty(authorization => authorization.ConcurrencyToken, concurrencyToken), cancellationToken);

            // Note: calling DbContext.SaveChangesAsync() is not necessary
            // with bulk update operations as they are executed immediately.
        }
#endif
        List<Exception>? exceptions = null;

        var result = 0L;

        foreach (var authorization in await (from authorization in context.Set<TAuthorization>()
                                                                          .Include(authorization => authorization.Application)
                                                                          .AsTracking()
                                             where authorization.Subject == subject
                                             select authorization).ToListAsync(cancellationToken))
        {
            authorization.Status = Statuses.Revoked;
            authorization.ConcurrencyToken = Guid.NewGuid().ToString();

            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }

            catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
            {
                // Reset the state of the entity to prevents future calls to SaveChangesAsync() from failing.
                context.Entry(authorization).State = EntityState.Unchanged;

                exceptions ??= [];
                exceptions.Add(exception);

                continue;
            }

            result++;
        }

        if (exceptions is not null)
        {
            throw new AggregateException(SR.GetResourceString(SR.ID0249), exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask SetApplicationIdAsync(TAuthorization authorization,
        string? identifier, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        var context = await Context.GetDbContextAsync(cancellationToken);

        if (!string.IsNullOrEmpty(identifier))
        {
#if SUPPORTS_DBSET_VALUETASK_FINDASYNC
            authorization.Application = await context.Set<TApplication>()
                .FindAsync([ConvertIdentifierFromString(identifier)], cancellationToken);
#else
            // Warning: when targeting older TFMs, FindAsync() is deliberately not used to work around a breaking
            // change introduced in Entity Framework Core 3.x (where a ValueTask instead of a Task is now returned).

            var key = ConvertIdentifierFromString(identifier);

            authorization.Application = GetTrackedEntity() ?? await QueryAsync() ??
                throw new InvalidOperationException(SR.GetResourceString(SR.ID0244));

            TApplication? GetTrackedEntity() =>
                (from entry in context.ChangeTracker.Entries<TApplication>()
                 where entry.Entity.Id is TKey identifier && identifier.Equals(key)
                 select entry.Entity).FirstOrDefault();

            Task<TApplication?> QueryAsync() =>
                (from application in context.Set<TApplication>().AsTracking()
                 where application.Id!.Equals(key)
                 select application).FirstOrDefaultAsync(cancellationToken);
#endif
        }

        else
        {
            // If the application is not attached to the authorization, try to load it manually.
            if (authorization.Application is null)
            {
                var reference = context.Entry(authorization).Reference(entry => entry.Application);
                if (reference.EntityEntry.State is EntityState.Detached)
                {
                    return;
                }

                await reference.LoadAsync(cancellationToken);
            }

            authorization.Application = null;
        }
    }

    /// <inheritdoc/>
    public virtual ValueTask SetCreationDateAsync(TAuthorization authorization,
        DateTimeOffset? date, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        authorization.CreationDate = date?.UtcDateTime;

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual ValueTask SetPropertiesAsync(TAuthorization authorization,
        ImmutableDictionary<string, JsonElement> properties, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        if (properties is not { Count: > 0 })
        {
            authorization.Properties = null;

            return ValueTask.CompletedTask;
        }

        using var stream = new MemoryStream();
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false
        });

        writer.WriteStartObject();

        foreach (var property in properties)
        {
            writer.WritePropertyName(property.Key);
            property.Value.WriteTo(writer);
        }

        writer.WriteEndObject();
        writer.Flush();

        authorization.Properties = Encoding.UTF8.GetString(stream.ToArray());

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual ValueTask SetScopesAsync(TAuthorization authorization,
        ImmutableArray<string> scopes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        if (scopes.IsDefaultOrEmpty)
        {
            authorization.Scopes = null;

            return ValueTask.CompletedTask;
        }

        using var stream = new MemoryStream();
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false
        });

        writer.WriteStartArray();

        foreach (var scope in scopes)
        {
            writer.WriteStringValue(scope);
        }

        writer.WriteEndArray();
        writer.Flush();

        authorization.Scopes = Encoding.UTF8.GetString(stream.ToArray());

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual ValueTask SetStatusAsync(TAuthorization authorization,
        string? status, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        authorization.Status = status;

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual ValueTask SetSubjectAsync(TAuthorization authorization,
        string? subject, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        authorization.Subject = subject;

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual ValueTask SetTypeAsync(TAuthorization authorization,
        string? type, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        authorization.Type = type;

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual async ValueTask UpdateAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        var context = await Context.GetDbContextAsync(cancellationToken);

        context.Attach(authorization);

        // Generate a new concurrency token and attach it
        // to the authorization before persisting the changes.
        authorization.ConcurrencyToken = Guid.NewGuid().ToString();

        context.Update(authorization);

        try
        {
            await context.SaveChangesAsync(cancellationToken);
        }

        catch (DbUpdateConcurrencyException exception)
        {
            // Reset the state of the entity to prevents future calls to SaveChangesAsync() from failing.
            context.Entry(authorization).State = EntityState.Unchanged;

            throw new ConcurrencyException(SR.GetResourceString(SR.ID0241), exception);
        }
    }

    /// <summary>
    /// Converts the provided identifier to a strongly typed key object.
    /// </summary>
    /// <param name="identifier">The identifier to convert.</param>
    /// <returns>An instance of <typeparamref name="TKey"/> representing the provided identifier.</returns>
    public virtual TKey? ConvertIdentifierFromString(string? identifier)
    {
        if (string.IsNullOrEmpty(identifier))
        {
            return default;
        }

        // Optimization: if the key is a string, directly return it as-is.
        if (typeof(TKey) == typeof(string))
        {
            return (TKey?) (object?) identifier;
        }

        else
        {
            var converter =
#if SUPPORTS_TYPE_DESCRIPTOR_TYPE_REGISTRATION
                TypeDescriptor.GetConverterFromRegisteredType(typeof(TKey));
#else
                TypeDescriptor.GetConverter(typeof(TKey));
#endif

            return (TKey?) converter.ConvertFromInvariantString(identifier);
        }
    }

    /// <summary>
    /// Converts the provided identifier to its string representation.
    /// </summary>
    /// <param name="identifier">The identifier to convert.</param>
    /// <returns>A <see cref="string"/> representation of the provided identifier.</returns>
    public virtual string? ConvertIdentifierToString(TKey? identifier)
    {
        if (Equals(identifier, default(TKey)))
        {
            return null;
        }

        // Optimization: if the key is a string, directly return it as-is.
        if (identifier is string value)
        {
            return value;
        }

        else
        {
            var converter =
#if SUPPORTS_TYPE_DESCRIPTOR_TYPE_REGISTRATION
                TypeDescriptor.GetConverterFromRegisteredType(typeof(TKey));
#else
                TypeDescriptor.GetConverter(typeof(TKey));
#endif

            return converter.ConvertToInvariantString(identifier);
        }
    }
}