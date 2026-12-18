/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using OpenIddict.Validation.Owin;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Exposes the necessary methods required to configure
/// the OpenIddict validation OWIN/Katana integration.
/// </summary>
public sealed class OpenIddictValidationOwinBuilder
{
    /// <summary>
    /// Initializes a new instance of <see cref="OpenIddictValidationOwinBuilder"/>.
    /// </summary>
    /// <param name="services">The services collection.</param>
    public OpenIddictValidationOwinBuilder(IServiceCollection services)
        => Services = services ?? throw new ArgumentNullException(nameof(services));

    /// <summary>
    /// Gets the services collection.
    /// </summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public IServiceCollection Services { get; }

    /// <summary>
    /// Enables validation of options during application startup.
    /// </summary>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder ValidateOnStart()
    {
        Services.AddOptionsWithValidateOnStart<OpenIddictValidationOwinOptions>();

        return this;
    }

    /// <summary>
    /// Amends the default OpenIddict validation OWIN/Katana configuration.
    /// </summary>
    /// <param name="configuration">The delegate used to configure the OpenIddict options.</param>
    /// <remarks>This extension can be safely called multiple times.</remarks>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    public OpenIddictValidationOwinBuilder Configure(Action<OpenIddictValidationOwinOptions> configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        Services.Configure(configuration);

        return this;
    }

    /// <summary>
    /// Disables the transport security requirement (HTTPS) enforced for the
    /// endpoints handled by the OpenIddict validation stack.
    /// </summary>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder DisableTransportSecurityRequirement()
        => Configure(options => options.DisableTransportSecurityRequirement = true);

    /// <summary>
    /// Prevents OpenIddict from extracting access tokens from the standard "Authorization" header.
    /// </summary>
    /// <remarks>
    /// Disabling access token extraction from the "Authorization" header is NOT recommended.
    /// </remarks>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder DisableAccessTokenExtractionFromAuthorizationHeader()
        => Configure(options => options.DisableAccessTokenExtractionFromAuthorizationHeader = true);

    /// <summary>
    /// Prevents OpenIddict from extracting access tokens from the standard "access_token" body form parameter.
    /// </summary>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder DisableAccessTokenExtractionFromBodyForm()
        => Configure(options => options.DisableAccessTokenExtractionFromBodyForm = true);

    /// <summary>
    /// Prevents OpenIddict from extracting access tokens from the standard "access_token" query string parameter.
    /// </summary>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder DisableAccessTokenExtractionFromQueryString()
        => Configure(options => options.DisableAccessTokenExtractionFromQueryString = true);

    /// <summary>
    /// Configures the OpenIddict validation OWIN integration to use active authentication.
    /// When using active authentication, the principal resolved from the access token is
    /// attached to the request context and 401/403 responses are automatically handled without
    /// requiring an explicit call to <see cref="AuthenticationManager.Challenge(string[])"/>.
    /// </summary>
    /// <remarks>
    /// To avoid collisions, using active authentication is strongly discouraged in applications
    /// registering multiple authentication middleware configured to use active authentication.
    /// </remarks>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder UseActiveAuthentication()
        => Configure(options => options.AuthenticationMode = AuthenticationMode.Active);

    /// <summary>
    /// Sets the realm returned to the caller as part of the WWW-Authenticate header.
    /// </summary>
    /// <param name="realm">The realm.</param>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder SetRealm(string realm)
    {
        ArgumentException.ThrowIfNullOrEmpty(realm);

        return Configure(options => options.Realm = realm);
    }

    /// <summary>
    /// Suppresses indentation for the JSON responses returned by the OWIN host.
    /// </summary>
    /// <returns>The <see cref="OpenIddictValidationOwinBuilder"/> instance.</returns>
    public OpenIddictValidationOwinBuilder SuppressJsonResponseIndentation()
        => Configure(options => options.SuppressJsonResponseIndentation = true);

    /// <inheritdoc/>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public override bool Equals([NotNullWhen(true)] object? obj) => base.Equals(obj);

    /// <inheritdoc/>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public override int GetHashCode() => base.GetHashCode();

    /// <inheritdoc/>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public override string? ToString() => base.ToString();
}
