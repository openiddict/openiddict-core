/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

namespace OpenIddict.Server;

/// <summary>
/// Represents the type of operation requested by a client application
/// when sending a request to the registration management endpoint.
/// </summary>
public enum OpenIddictServerRegistrationManagementOperation
{
    /// <summary>
    /// Unknown operation.
    /// </summary>
    Unknown = 0,

    /// <summary>
    /// Read operation, used to retrieve the current client metadata.
    /// </summary>
    Read = 1,

    /// <summary>
    /// Update operation, used to replace the current client metadata.
    /// </summary>
    Update = 2,

    /// <summary>
    /// Delete operation, used to deprovision the client application.
    /// </summary>
    Delete = 3
}
