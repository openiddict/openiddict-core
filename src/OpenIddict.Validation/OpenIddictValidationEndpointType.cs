/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

namespace OpenIddict.Validation;

/// <summary>
/// Represents the type of an OpenIddict validation endpoint.
/// </summary>
public enum OpenIddictValidationEndpointType
{
    /// <summary>
    /// Unknown endpoint.
    /// </summary>
    Unknown = 0,

    /// <summary>
    /// Protected resource metadata endpoint.
    /// </summary>
    ProtectedResourceMetadata = 1,

    /// <summary>
    /// JSON Web Key Set endpoint.
    /// </summary>
    JsonWebKeySet = 2
}
