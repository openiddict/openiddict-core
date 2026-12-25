/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

namespace OpenIddict.Validation.Owin;

/// <summary>
/// Provides various settings needed to configure the OpenIddict OWIN validation integration.
/// </summary>
public sealed class OpenIddictValidationOwinOptions
{
    /// <summary>
    /// Gets or sets a boolean indicating whether incoming requests arriving on insecure endpoints should be rejected.
    /// By default, this property is set to <see langword="false"/> to help mitigate man-in-the-middle attacks.
    /// </summary>
    /// <remarks>
    /// Note: this setting only applies to the endpoints handled by the OpenIddict validation stack
    /// (e.g the protected resource metadata or JSON Web Key Set endpoints), not to API requests.
    /// </remarks>
    public bool DisableTransportSecurityRequirement { get; set; }

    /// <summary>
    /// Gets or sets the authentication mode that will be assigned to the OpenIddict
    /// OWIN validation middleware: when using the active mode, the authentication
    /// middleware will automatically populate the user identity when the request
    /// is processed and will infer a challenge response from HTTP 401 responses.
    /// </summary>
    public AuthenticationMode AuthenticationMode { get; set; } = AuthenticationMode.Passive;

    /// <summary>
    /// Gets or sets a boolean indicating whether the built-in logic extracting
    /// access tokens from the standard "Authorization" header should be disabled.
    /// </summary>
    /// <remarks>
    /// Disabling access token extraction from the "Authorization" header is NOT recommended.
    /// </remarks>
    public bool DisableAccessTokenExtractionFromAuthorizationHeader { get; set; }

    /// <summary>
    /// Gets or sets a boolean indicating whether the built-in logic extracting access
    /// tokens from the standard "access_token" body form parameter should be disabled.
    /// </summary>
    public bool DisableAccessTokenExtractionFromBodyForm { get; set; }

    /// <summary>
    /// Gets or sets a boolean indicating whether the built-in logic extracting access
    /// tokens from the standard "access_token" query string parameter should be disabled.
    /// </summary>
    public bool DisableAccessTokenExtractionFromQueryString { get; set; }

    /// <summary>
    /// Gets or sets the optional "realm" value returned to the caller as part of the WWW-Authenticate header.
    /// </summary>
    public string? Realm { get; set; }

    /// <summary>
    /// Gets or sets a boolean whether JSON response indentation should be suppressed or not.
    /// </summary>
    public bool SuppressJsonResponseIndentation { get; set; }
}
