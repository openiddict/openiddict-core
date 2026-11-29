/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.MongoDb;
using OpenIddict.MongoDb.Models;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Exposes extensions allowing to register the OpenIddict MongoDB services.
/// </summary>
public static class OpenIddictMongoDbExtensions
{
    /// <summary>
    /// Registers the MongoDB stores services in the DI container and
    /// configures OpenIddict to use the MongoDB entities by default.
    /// </summary>
    /// <param name="builder">The services builder used by OpenIddict to register new services.</param>
    /// <remarks>This extension can be safely called multiple times.</remarks>
    /// <returns>The <see cref="OpenIddictMongoDbBuilder"/> instance.</returns>
    public static OpenIddictMongoDbBuilder UseMongoDb(this OpenIddictCoreBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        // Note: Mongo uses simple binary comparison checks by default so the additional
        // query filtering applied by the default OpenIddict managers can be safely disabled.
        builder.DisableAdditionalFiltering();

        builder.SetDefaultApplicationEntity<OpenIddictMongoDbApplication>()
               .SetDefaultAuthorizationEntity<OpenIddictMongoDbAuthorization>()
               .SetDefaultResourceEntity<OpenIddictMongoDbResource>()
               .SetDefaultScopeEntity<OpenIddictMongoDbScope>()
               .SetDefaultSessionEntity<OpenIddictMongoDbSession>()
               .SetDefaultTokenEntity<OpenIddictMongoDbToken>();

        // Note: the Mongo stores don't depend on scoped/transient services and thus can
        // be safely registered as singleton services and shared/reused across requests.
        builder.ReplaceApplicationStore<OpenIddictMongoDbApplication, OpenIddictMongoDbApplicationStore>(ServiceLifetime.Singleton)
               .ReplaceAuthorizationStore<OpenIddictMongoDbAuthorization, OpenIddictMongoDbAuthorizationStore>(ServiceLifetime.Singleton)
               .ReplaceResourceStore<OpenIddictMongoDbResource, OpenIddictMongoDbResourceStore>(ServiceLifetime.Singleton)
               .ReplaceScopeStore<OpenIddictMongoDbScope, OpenIddictMongoDbScopeStore>(ServiceLifetime.Singleton)
               .ReplaceSessionStore<OpenIddictMongoDbSession, OpenIddictMongoDbSessionStore>(ServiceLifetime.Singleton)
               .ReplaceTokenStore<OpenIddictMongoDbToken, OpenIddictMongoDbTokenStore>(ServiceLifetime.Singleton);

        // Note: TryAddEnumerable() is used here to ensure the initializer is registered only once.
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<
            IPostConfigureOptions<OpenIddictMongoDbOptions>, OpenIddictMongoDbConfiguration>());

        builder.Services.TryAddSingleton<IOpenIddictMongoDbContext, OpenIddictMongoDbContext>();

        return new OpenIddictMongoDbBuilder(builder.Services);
    }

    /// <summary>
    /// Registers the MongoDB stores services in the DI container and
    /// configures OpenIddict to use the MongoDB entities by default.
    /// </summary>
    /// <param name="builder">The services builder used by OpenIddict to register new services.</param>
    /// <param name="configuration">The configuration delegate used to configure the MongoDB services.</param>
    /// <remarks>This extension can be safely called multiple times.</remarks>
    /// <returns>The <see cref="OpenIddictCoreBuilder"/> instance.</returns>
    public static OpenIddictCoreBuilder UseMongoDb(
        this OpenIddictCoreBuilder builder, Action<OpenIddictMongoDbBuilder> configuration)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configuration);

        configuration(builder.UseMongoDb());

        return builder;
    }
}
