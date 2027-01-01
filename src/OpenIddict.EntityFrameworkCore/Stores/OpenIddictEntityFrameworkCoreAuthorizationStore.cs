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
using System.Text.Json;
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
                                                    OpenIddictEntityFrameworkCoreSession,
                                                    OpenIddictEntityFrameworkCoreToken, string>
{
    public OpenIddictEntityFrameworkCoreAuthorizationStore(
        IOpenIddictEntityFrameworkCoreContext context,
        IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
        : base(context, options)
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
                                                    OpenIddictEntityFrameworkCoreSession<TKey>,
                                                    OpenIddictEntityFrameworkCoreToken<TKey>, TKey>
    where TKey : notnull, IEquatable<TKey>
{
    public OpenIddictEntityFrameworkCoreAuthorizationStore(
        IOpenIddictEntityFrameworkCoreContext context,
        IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
        : base(context, options)
    {
    }
}

/// <summary>
/// Provides methods allowing to manage the authorizations stored in a database.
/// </summary>
/// <typeparam name="TAuthorization">The type of the authorization entity.</typeparam>
/// <typeparam name="TApplication">The type of the application entity.</typeparam>
/// <typeparam name="TSession">The type of the session entity.</typeparam>
/// <typeparam name="TToken">The type of the token entity.</typeparam>
/// <typeparam name="TKey">The type of the entity primary keys.</typeparam>
public class OpenIddictEntityFrameworkCoreAuthorizationStore<
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TAuthorization,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TApplication,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TSession,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TToken,
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.All)] TKey> : IOpenIddictAuthorizationStore<TAuthorization>
    where TAuthorization : OpenIddictEntityFrameworkCoreAuthorization<TKey, TApplication, TSession, TToken>
    where TApplication : OpenIddictEntityFrameworkCoreApplication<TKey, TAuthorization, TSession, TToken>
    where TToken : OpenIddictEntityFrameworkCoreToken<TKey, TApplication, TAuthorization, TSession>
    where TSession : OpenIddictEntityFrameworkCoreSession<TKey, TApplication, TAuthorization, TToken>
    where TKey : notnull, IEquatable<TKey>
{
    public OpenIddictEntityFrameworkCoreAuthorizationStore(
        IOpenIddictEntityFrameworkCoreContext context,
        IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
    {
        Context = context ?? throw new ArgumentNullException(nameof(context));
        Options = options ?? throw new ArgumentNullException(nameof(options));
    }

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
    public virtual async ValueTask<long> CountAsync<TState, TResult>(
        Func<IQueryable<TAuthorization>, TState, IQueryable<TResult>> query,
        TState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);

        var context = await Context.GetDbContextAsync(cancellationToken);

        return await query(context.Set<TAuthorization>(), state).LongCountAsync(cancellationToken);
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

        if (!Options.CurrentValue.DisableBulkOperations)
        {
            var strategy = context.Database.CreateExecutionStrategy();
            await strategy.ExecuteAsync(async () =>
            {
                // To prevent an SQL exception from being thrown if a new associated entity is
                // created after the existing entries have been listed, the following logic is
                // executed in a serializable transaction, that will lock the affected tables.
                await using var transaction = await CreateTransactionAsync(context,
                    IsolationLevel.Serializable, cancellationToken);

                // Remove all the tokens associated with the authorization.
                await (from token in context.Set<TToken>().AsTracking()
                       where token.Authorization!.Id!.Equals(authorization.Id)
                       select token).ExecuteDeleteAsync(cancellationToken);

                // Remove all the tokens attached to the sessions associated with the authorization.
                await (from token in context.Set<TToken>()
                       where token.Session!.Authorization!.Id!.Equals(authorization.Id)
                       select token).ExecuteDeleteAsync(cancellationToken);

                // Remove all the sessions associated with the authorization.
                await (from session in context.Set<TSession>()
                       where session.Authorization!.Id!.Equals(authorization.Id)
                       select session).ExecuteDeleteAsync(cancellationToken);

                // Note: calling DbContext.SaveChangesAsync() is not necessary
                // with bulk delete operations as they are executed immediately.

                context.Remove(authorization);

                try
                {
                    await context.SaveChangesAsync(cancellationToken);

                    if (transaction is not null)
                    {
                        await transaction.CommitAsync(cancellationToken);
                    }
                }

                catch (DbUpdateConcurrencyException exception)
                {
                    // Reset the state of the updated entities to prevents future calls from failing.
                    context.Entry(authorization).State = EntityState.Unchanged;

                    throw new ConcurrencyException(SR.GetResourceString(SR.ID0239), exception);
                }
            });
        }

        else
        {
            var strategy = context.Database.CreateExecutionStrategy();
            await strategy.ExecuteAsync(async () =>
            {
                // To prevent an SQL exception from being thrown if a new associated entity is
                // created after the existing entries have been listed, the following logic is
                // executed in a serializable transaction, that will lock the affected tables.
                await using var transaction = await CreateTransactionAsync(context,
                    IsolationLevel.Serializable, cancellationToken);

                // Remove all the tokens associated with the authorization.
                var tokens = await (from token in context.Set<TToken>().AsTracking()
                                    where token.Authorization!.Id!.Equals(authorization.Id)
                                    select token).ToListAsync(cancellationToken);

                foreach (var token in tokens)
                {
                    context.Remove(token);
                }

                // Remove all the sessions associated with the authorization
                // and the tokens attached to these authorizations and sessions.
                var sessions = await
                    (from session in context.Set<TSession>().Include(static session => session.Tokens).AsTracking()
                     where session.Authorization!.Id!.Equals(authorization.Id)
                     select session).ToListAsync(cancellationToken);

                foreach (var session in sessions)
                {
                    if (session.Authorization is not null)
                    {
                        foreach (var token in session.Authorization.Tokens)
                        {
                            context.Remove(token);
                        }

                        context.Remove(session.Authorization);
                    }

                    foreach (var token in session.Tokens)
                    {
                        context.Remove(token);
                    }

                    context.Remove(session);
                }

                context.Remove(authorization);

                try
                {
                    await context.SaveChangesAsync(cancellationToken);

                    if (transaction is not null)
                    {
                        await transaction.CommitAsync(cancellationToken);
                    }
                }

                catch (DbUpdateConcurrencyException exception)
                {
                    // Reset the state of the updated entities to prevents future calls from failing.
                    context.Entry(authorization).State = EntityState.Unchanged;

                    foreach (var token in tokens)
                    {
                        context.Entry(token).State = EntityState.Unchanged;
                    }

                    throw new ConcurrencyException(SR.GetResourceString(SR.ID0239), exception);
                }
            });
        }
    }

    /// <inheritdoc/>
    public virtual async IAsyncEnumerable<TAuthorization> FindAsync(
        (string? Subject, string? ApplicationId, string? Status,
         string? Type, ImmutableHashSet<string>? RequiredScopes) query,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        IQueryable<TAuthorization> authorizations = context.Set<TAuthorization>()
            .Include(static authorization => authorization.Application)
            .AsTracking();

        if (!string.IsNullOrEmpty(query.Subject))
        {
            authorizations = authorizations.Where(authorization => authorization.Subject == query.Subject);
        }

        if (!string.IsNullOrEmpty(query.ApplicationId))
        {
            var key = ConvertIdentifierFromString(query.ApplicationId);
            authorizations = authorizations.Where(authorization => authorization.Application!.Id!.Equals(key));
        }

        if (!string.IsNullOrEmpty(query.Status))
        {
            authorizations = authorizations.Where(authorization => authorization.Status == query.Status);
        }

        if (!string.IsNullOrEmpty(query.Type))
        {
            authorizations = authorizations.Where(authorization => authorization.Type == query.Type);
        }

        // Note: Entity Framework 6.x cannot translate the logic used to filter authorizations by scopes in a
        // SQL query so the filtering is done manually after the results have been retrieved from the database.
        await foreach (var authorization in authorizations.AsAsyncEnumerable().WithCancellation(cancellationToken))
        {
            if (query.RequiredScopes is { IsEmpty: false } scopes &&
                !(await GetScopesAsync(authorization, cancellationToken)).IsSupersetOf(scopes))
            {
                continue;
            }

            yield return authorization;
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

            await foreach (var authorization in
                (from authorization in context.Set<TAuthorization>()
                    .Include(static authorization => authorization.Application)
                    .AsTracking()
                 where authorization.Application!.Id!.Equals(key)
                 select authorization).AsAsyncEnumerable().WithCancellation(cancellationToken))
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

        return await context.Set<TAuthorization>().FindAsync([key], cancellationToken);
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
                (from authorization in context.Set<TAuthorization>()
                    .Include(static authorization => authorization.Application)
                    .AsTracking()
                 where authorization.Subject == subject
                 select authorization).AsAsyncEnumerable().WithCancellation(cancellationToken))
            {
                yield return authorization;
            }
        }
    }

    /// <inheritdoc/>
    public virtual async ValueTask<string?> GetApplicationIdAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        // If the application is not attached to the authorization, try to load it manually.
        if (authorization.Application is null)
        {
            var context = await Context.GetDbContextAsync(cancellationToken);

            var reference = context.Entry(authorization).Reference(static entry => entry.Application);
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

        return await query(context.Set<TAuthorization>()
            .Include(static authorization => authorization.Application)
            .AsTracking(), state).FirstOrDefaultAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public virtual ValueTask<DateTimeOffset?> GetCreationDateAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        return new(authorization.CreationDate is DateTime date ? new DateTimeOffset(DateTime.SpecifyKind(date, DateTimeKind.Utc)) : null);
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

        return new(authorization.Properties is { Count: > 0 } properties
            ? [with(StringComparer.Ordinal), .. properties]
            : [with(StringComparer.Ordinal)]);
    }

    /// <inheritdoc/>
    public virtual ValueTask<ImmutableHashSet<string>> GetScopesAsync(TAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        return new(authorization.Scopes is { Length: > 0 } scopes
            ? [with(StringComparer.Ordinal), .. scopes]
            : [with(StringComparer.Ordinal)]);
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
                new InvalidOperationException(SR.GetResourceString(SR.ID0240), exception)));
        }
    }

    /// <inheritdoc/>
    public virtual async IAsyncEnumerable<TAuthorization> ListAsync(int? count, int? offset,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        var query = context.Set<TAuthorization>()
            .Include(static authorization => authorization.Application)
            .OrderBy(static authorization => authorization.Id!)
            .AsTracking();

        if (offset is not null)
        {
            query = query.Skip(offset.Value);
        }

        if (count is not null)
        {
            query = query.Take(count.Value);
        }

        await foreach (var authorization in query.AsAsyncEnumerable().WithCancellation(cancellationToken))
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

            await foreach (var authorization in query(context.Set<TAuthorization>()
                .Include(static authorization => authorization.Application)
                .AsTracking(), state).AsAsyncEnumerable().WithCancellation(cancellationToken))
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

            if (!Options.CurrentValue.DisableBulkOperations)
            {
                try
                {
                    var count = await
                        (from authorization in context.Set<TAuthorization>()
                         where authorization.CreationDate < date
                         where authorization.Status != Statuses.Valid || authorization.Type == AuthorizationTypes.AdHoc
                         where !authorization.Sessions.Any()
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
            {
                var strategy = context.Database.CreateExecutionStrategy();
                var count = await strategy.ExecuteAsync(async () =>
                {
                    // To prevent concurrency exceptions from being thrown if an entry is modified
                    // after it was retrieved from the database, the following logic is executed in
                    // a repeatable read transaction, that will put a lock on the retrieved entries
                    // and thus prevent them from being concurrently modified outside this block.
                    await using var transaction = await CreateTransactionAsync(context,
                        IsolationLevel.RepeatableRead, cancellationToken);

                    var authorizations = await
                        (from authorization in context.Set<TAuthorization>()
                            .Include(static authorization => authorization.Tokens)
                            .AsTracking()
                         where authorization.CreationDate < date
                         where authorization.Status != Statuses.Valid || authorization.Type == AuthorizationTypes.AdHoc
                         where !authorization.Sessions.Any()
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

                            if (transaction is not null)
                            {
                                await transaction.CommitAsync(cancellationToken);
                            }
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

                    return authorizations.Count;
                });

                if (count is 0)
                {
                    break;
                }

                result += count;
            }
        }

        if (exceptions is { Count: > 0 })
        {
            throw new AggregateException(exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> RevokeAsync(string? subject, string? client, string? status, string? type, CancellationToken cancellationToken)
    {
        var context = await Context.GetDbContextAsync(cancellationToken);

        IQueryable<TAuthorization> query = Options.CurrentValue.DisableBulkOperations
            ? context.Set<TAuthorization>().Include(static authorization => authorization.Application).AsTracking()
            : context.Set<TAuthorization>();

        if (!string.IsNullOrEmpty(subject))
        {
            query = query.Where(authorization => authorization.Subject == subject);
        }

        if (!string.IsNullOrEmpty(client))
        {
            var key = ConvertIdentifierFromString(client);

            query = query.Where(authorization => authorization.Application!.Id!.Equals(key));
        }

        if (!string.IsNullOrEmpty(status))
        {
            query = query.Where(authorization => authorization.Status == status);
        }

        if (!string.IsNullOrEmpty(type))
        {
            query = query.Where(authorization => authorization.Type == type);
        }

        if (!Options.CurrentValue.DisableBulkOperations)
        {
            return await query.ExecuteUpdateAsync(entity => entity
                .SetProperty(authorization => authorization.Status, Statuses.Revoked)
                .SetProperty(authorization => authorization.ConcurrencyToken, Guid.NewGuid().ToString()), cancellationToken);

            // Note: calling DbContext.SaveChangesAsync() is not necessary
            // with bulk update operations as they are executed immediately.
        }

        List<Exception>? exceptions = null;

        var result = 0L;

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
                // Reset the state of the updated entities to prevents future calls from failing.
                context.Entry(authorization).State = EntityState.Unchanged;

                exceptions ??= new List<Exception>(capacity: 1);
                exceptions.Add(exception);

                continue;
            }

            result++;
        }

        if (exceptions is { Count: > 0 })
        {
            throw new AggregateException(exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> RevokeByApplicationIdAsync(string identifier, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(identifier);

        var context = await Context.GetDbContextAsync(cancellationToken);
        var key = ConvertIdentifierFromString(identifier);

        if (!Options.CurrentValue.DisableBulkOperations)
        {
            return await (
                from authorization in context.Set<TAuthorization>()
                where authorization.Application!.Id!.Equals(key)
                select authorization).ExecuteUpdateAsync(entity => entity
                    .SetProperty(authorization => authorization.Status, Statuses.Revoked)
                    .SetProperty(authorization => authorization.ConcurrencyToken, Guid.NewGuid().ToString()), cancellationToken);

            // Note: calling DbContext.SaveChangesAsync() is not necessary
            // with bulk update operations as they are executed immediately.
        }

        List<Exception>? exceptions = null;

        var result = 0L;

        foreach (var authorization in await (from authorization in context.Set<TAuthorization>()
                                                .Include(static authorization => authorization.Application)
                                                .AsTracking()
                                             where authorization.Application!.Id!.Equals(key)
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
                // Reset the state of the updated entities to prevents future calls from failing.
                context.Entry(authorization).State = EntityState.Unchanged;

                exceptions ??= new List<Exception>(capacity: 1);
                exceptions.Add(exception);

                continue;
            }

            result++;
        }

        if (exceptions is { Count: > 0 })
        {
            throw new AggregateException(exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<long> RevokeBySubjectAsync(string subject, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(subject);

        var context = await Context.GetDbContextAsync(cancellationToken);

        if (!Options.CurrentValue.DisableBulkOperations)
        {
            return await (
                from authorization in context.Set<TAuthorization>()
                where authorization.Subject == subject
                select authorization).ExecuteUpdateAsync(entity => entity
                    .SetProperty(authorization => authorization.Status, Statuses.Revoked)
                    .SetProperty(authorization => authorization.ConcurrencyToken, Guid.NewGuid().ToString()), cancellationToken);

            // Note: calling DbContext.SaveChangesAsync() is not necessary
            // with bulk update operations as they are executed immediately.
        }

        List<Exception>? exceptions = null;

        var result = 0L;

        foreach (var authorization in await (from authorization in context.Set<TAuthorization>()
                                                .Include(static authorization => authorization.Application)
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
                // Reset the state of the updated entities to prevents future calls from failing.
                context.Entry(authorization).State = EntityState.Unchanged;

                exceptions ??= new List<Exception>(capacity: 1);
                exceptions.Add(exception);

                continue;
            }

            result++;
        }

        if (exceptions is { Count: > 0 })
        {
            throw new AggregateException(exceptions);
        }

        return result;
    }

    /// <inheritdoc/>
    public virtual async ValueTask SetApplicationIdAsync(TAuthorization authorization,
        string? identifier, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);

        if (!string.IsNullOrEmpty(identifier))
        {
            var context = await Context.GetDbContextAsync(cancellationToken);

            authorization.Application = await context.Set<TApplication>()
                .FindAsync([ConvertIdentifierFromString(identifier)], cancellationToken)
                ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0244));
        }

        else
        {
            // If the application is not attached to the authorization, try to load it manually.
            if (authorization.Application is null)
            {
                var context = await Context.GetDbContextAsync(cancellationToken);

                var reference = context.Entry(authorization).Reference(static entry => entry.Application);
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

        authorization.Properties = properties;

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public virtual ValueTask SetScopesAsync(TAuthorization authorization,
        ImmutableHashSet<string> scopes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        ArgumentNullException.ThrowIfNull(scopes);

        authorization.Scopes = !scopes.IsEmpty ? [.. scopes] : null;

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
            // Reset the state of the updated entities to prevents future calls from failing.
            context.Entry(authorization).State = EntityState.Unchanged;

            throw new ConcurrencyException(SR.GetResourceString(SR.ID0239), exception);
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

        var converter = TypeDescriptor.GetConverterFromRegisteredType(typeof(TKey));

        return (TKey?) converter.ConvertFromInvariantString(identifier);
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

        var converter = TypeDescriptor.GetConverterFromRegisteredType(typeof(TKey));

        return converter.ConvertToInvariantString(identifier);
    }

    /// <summary>
    /// Tries to create a new <see cref="IDbContextTransaction"/> with the specified <paramref name="level"/>.
    /// </summary>
    /// <param name="context">The Entity Framework Core context.</param>
    /// <param name="level">The desired level of isolation.</param>
    /// <param name="cancellationToken">The <see cref="CancellationToken"/> that can be used to abort the operation.</param>
    /// <returns>The <see cref="IDbContextTransaction"/> if it could be created, <see langword="null"/> otherwise.</returns>
    protected virtual async ValueTask<IDbContextTransaction?> CreateTransactionAsync(
        DbContext context, IsolationLevel level, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        // Note: transactions that specify an explicit isolation level are only supported by
        // relational providers and trying to use them with a different provider results in
        // an invalid operation exception being thrown at runtime. To prevent that, a manual
        // check is made to ensure the underlying transaction manager is relational.
        var manager = context.GetService<IDbContextTransactionManager>();
        if (manager is IRelationalTransactionManager)
        {
            try
            {
                return await context.Database.BeginTransactionAsync(level, cancellationToken);
            }

            catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
            {
                return null;
            }
        }

        return null;
    }
}