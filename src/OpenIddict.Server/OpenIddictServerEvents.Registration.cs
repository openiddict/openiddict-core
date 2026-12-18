/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

namespace OpenIddict.Server;

public static partial class OpenIddictServerEvents
{
    /// <summary>
    /// Represents an event called for each request to the registration endpoint to give the user code
    /// a chance to manually extract the registration request from the ambient HTTP context.
    /// </summary>
    public sealed class ExtractRegistrationRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ExtractRegistrationRequestContext"/> class.
        /// </summary>
        public ExtractRegistrationRequestContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request, or <see langword="null"/> if it wasn't extracted yet.
        /// </summary>
        public OpenIddictRequest? Request
        {
            get => Transaction.Request;
            set => Transaction.Request = value;
        }
    }

    /// <summary>
    /// Represents an event called for each request to the registration endpoint
    /// to determine if the request is valid and should continue to be processed.
    /// </summary>
    public sealed class ValidateRegistrationRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ValidateRegistrationRequestContext"/> class.
        /// </summary>
        public ValidateRegistrationRequestContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request.
        /// </summary>
        public OpenIddictRequest Request
        {
            get => Transaction.Request!;
            set => Transaction.Request = value;
        }
    }

    /// <summary>
    /// Represents an event called for each validated registration request
    /// to allow the user code to decide how the request should be handled.
    /// </summary>
    public sealed class HandleRegistrationRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="HandleRegistrationRequestContext"/> class.
        /// </summary>
        public HandleRegistrationRequestContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request.
        /// </summary>
        public OpenIddictRequest Request
        {
            get => Transaction.Request!;
            set => Transaction.Request = value;
        }

        /// <summary>
        /// Gets or sets the client application created by the registration request, if applicable.
        /// </summary>
        public object? Application { get; set; }

        /// <summary>
        /// Gets the application descriptor used to create or update the client application.
        /// </summary>
        public OpenIddictApplicationDescriptor Descriptor { get; } = new();

        /// <summary>
        /// Gets or sets the client secret assigned to the client application, if applicable.
        /// Note: when specified, the client secret is returned to the client application.
        /// </summary>
        public string? ClientSecret { get; set; }

        /// <summary>
        /// Gets or sets the registration access token that will be returned to the client application, if applicable.
        /// </summary>
        public string? RegistrationAccessToken { get; set; }

        /// <summary>
        /// Gets the additional client metadata that will be returned to the client application.
        /// </summary>
        public Dictionary<string, OpenIddictParameter> Metadata { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Represents an event called before the registration response is returned to the caller.
    /// </summary>
    public sealed class ApplyRegistrationResponseContext : BaseRequestContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ApplyRegistrationResponseContext"/> class.
        /// </summary>
        public ApplyRegistrationResponseContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request, or <see langword="null"/> if it couldn't be extracted.
        /// </summary>
        public OpenIddictRequest? Request
        {
            get => Transaction.Request;
            set => Transaction.Request = value;
        }

        /// <summary>
        /// Gets or sets the response.
        /// </summary>
        public OpenIddictResponse Response
        {
            get => Transaction.Response!;
            set => Transaction.Response = value;
        }

        /// <summary>
        /// Gets the error code returned to the client application.
        /// When the response indicates a successful response,
        /// this property returns <see langword="null"/>.
        /// </summary>
        public string? Error => Response.Error;
    }

    /// <summary>
    /// Represents an event called for each request to the registration management endpoint to give the user
    /// code a chance to manually extract the registration management request from the ambient HTTP context.
    /// </summary>
    public sealed class ExtractRegistrationManagementRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ExtractRegistrationManagementRequestContext"/> class.
        /// </summary>
        public ExtractRegistrationManagementRequestContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request, or <see langword="null"/> if it wasn't extracted yet.
        /// </summary>
        public OpenIddictRequest? Request
        {
            get => Transaction.Request;
            set => Transaction.Request = value;
        }

        /// <summary>
        /// Gets or sets the operation requested by the client application.
        /// </summary>
        public OpenIddictServerRegistrationManagementOperation Operation
        {
            get => Transaction.GetRegistrationManagementOperation();
            set => Transaction.SetRegistrationManagementOperation(value);
        }
    }

    /// <summary>
    /// Represents an event called for each request to the registration management endpoint
    /// to determine if the request is valid and should continue to be processed.
    /// </summary>
    public sealed class ValidateRegistrationManagementRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ValidateRegistrationManagementRequestContext"/> class.
        /// </summary>
        public ValidateRegistrationManagementRequestContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request.
        /// </summary>
        public OpenIddictRequest Request
        {
            get => Transaction.Request!;
            set => Transaction.Request = value;
        }

        /// <summary>
        /// Gets the operation requested by the client application.
        /// </summary>
        public OpenIddictServerRegistrationManagementOperation Operation => Transaction.GetRegistrationManagementOperation();

        /// <summary>
        /// Gets or sets the client application associated with the registration access token, if available.
        /// </summary>
        public object? Application { get; set; }
    }

    /// <summary>
    /// Represents an event called for each validated registration management request
    /// to allow the user code to decide how the request should be handled.
    /// </summary>
    public sealed class HandleRegistrationManagementRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="HandleRegistrationManagementRequestContext"/> class.
        /// </summary>
        public HandleRegistrationManagementRequestContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request.
        /// </summary>
        public OpenIddictRequest Request
        {
            get => Transaction.Request!;
            set => Transaction.Request = value;
        }

        /// <summary>
        /// Gets the operation requested by the client application.
        /// </summary>
        public OpenIddictServerRegistrationManagementOperation Operation => Transaction.GetRegistrationManagementOperation();

        /// <summary>
        /// Gets or sets the client application associated with the registration access token, if available.
        /// </summary>
        public object? Application { get; set; }

        /// <summary>
        /// Gets the application descriptor used to create or update the client application.
        /// </summary>
        public OpenIddictApplicationDescriptor Descriptor { get; } = new();

        /// <summary>
        /// Gets or sets the client secret assigned to the client application, if applicable.
        /// Note: when specified, the client secret is returned to the client application.
        /// </summary>
        public string? ClientSecret { get; set; }

        /// <summary>
        /// Gets or sets the registration access token that will be returned to the client application, if applicable.
        /// </summary>
        public string? RegistrationAccessToken { get; set; }

        /// <summary>
        /// Gets the additional client metadata that will be returned to the client application.
        /// </summary>
        public Dictionary<string, OpenIddictParameter> Metadata { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Represents an event called before the registration management response is returned to the caller.
    /// </summary>
    public sealed class ApplyRegistrationManagementResponseContext : BaseRequestContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ApplyRegistrationManagementResponseContext"/> class.
        /// </summary>
        public ApplyRegistrationManagementResponseContext(OpenIddictServerTransaction transaction)
            : base(transaction)
        {
        }

        /// <summary>
        /// Gets or sets the request, or <see langword="null"/> if it couldn't be extracted.
        /// </summary>
        public OpenIddictRequest? Request
        {
            get => Transaction.Request;
            set => Transaction.Request = value;
        }

        /// <summary>
        /// Gets or sets the response.
        /// </summary>
        public OpenIddictResponse Response
        {
            get => Transaction.Response!;
            set => Transaction.Response = value;
        }

        /// <summary>
        /// Gets the error code returned to the client application.
        /// When the response indicates a successful response,
        /// this property returns <see langword="null"/>.
        /// </summary>
        public string? Error => Response.Error;

        /// <summary>
        /// Gets the operation requested by the client application.
        /// </summary>
        public OpenIddictServerRegistrationManagementOperation Operation => Transaction.GetRegistrationManagementOperation();
    }
}
