/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

namespace OpenIddict.MongoDb;

/// <summary>
/// Provides various settings needed to configure the OpenIddict MongoDB integration.
/// </summary>
public sealed class OpenIddictMongoDbOptions
{
    /// <summary>
    /// Gets or sets the name of the applications collection (by default, openiddict.applications).
    /// </summary>
    public string ApplicationsCollectionName { get; set; } = "openiddict.applications";

    /// <summary>
    /// Gets or sets the name of the authorizations collection (by default, openiddict.authorizations).
    /// </summary>
    public string AuthorizationsCollectionName { get; set; } = "openiddict.authorizations";

    /// <summary>
    /// Gets or sets the <see cref="IMongoDatabase"/> used by the OpenIddict stores.
    /// If no value is explicitly set, the database is resolved from the DI container.
    /// </summary>
    public IMongoDatabase? Database { get; set; }

    /// <summary>
    /// Gets or sets the name of the resources collection (by default, openiddict.resources).
    /// </summary>
    public string ResourcesCollectionName { get; set; } = "openiddict.resources";

    /// <summary>
    /// Gets or sets the name of the scopes collection (by default, openiddict.scopes).
    /// </summary>
    public string ScopesCollectionName { get; set; } = "openiddict.scopes";

    /// <summary>
    /// Gets or sets the name of the sessions collection (by default, openiddict.sessions).
    /// </summary>
    public string SessionsCollectionName { get; set; } = "openiddict.sessions";

    /// <summary>
    /// Gets or sets the time provider.
    /// </summary>
    /// <remarks>
    /// Note: if this property is not explicitly set, the time provider is automatically
    /// resolved from the OpenIddict core options or from the dependency injection container.
    /// If no service can be found, <see cref="TimeProvider.System"/> is used.
    /// </remarks>
    public TimeProvider TimeProvider { get; set; } = default!;

    /// <summary>
    /// Gets or sets the name of the tokens collection (by default, openiddict.tokens).
    /// </summary>
    public string TokensCollectionName { get; set; } = "openiddict.tokens";
}
