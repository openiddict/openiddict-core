/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using Microsoft.IdentityModel.Tokens;

namespace OpenIddict.Validation;

public static partial class OpenIddictValidationEvents
{
    /// <summary>
    /// Represents an event called for each request to the configuration endpoint
    /// to give the user code a chance to add parameters to the configuration request.
    /// </summary>
    public sealed class PrepareConfigurationRequestContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="PrepareConfigurationRequestContext"/> class.
        /// </summary>
        public PrepareConfigurationRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each request to the configuration endpoint
    /// to send the configuration request to the remote authorization server.
    /// </summary>
    public sealed class ApplyConfigurationRequestContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ApplyConfigurationRequestContext"/> class.
        /// </summary>
        public ApplyConfigurationRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each configuration response
    /// to extract the response parameters from the server response.
    /// </summary>
    public sealed class ExtractConfigurationResponseContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ExtractConfigurationResponseContext"/> class.
        /// </summary>
        public ExtractConfigurationResponseContext(OpenIddictValidationTransaction transaction)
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
        /// Gets or sets the response, or <see langword="null"/> if it wasn't extracted yet.
        /// </summary>
        public OpenIddictResponse? Response
        {
            get => Transaction.Response;
            set => Transaction.Response = value;
        }
    }

    /// <summary>
    /// Represents an event called for each configuration response.
    /// </summary>
    public sealed class HandleConfigurationResponseContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="HandleConfigurationResponseContext"/> class.
        /// </summary>
        public HandleConfigurationResponseContext(OpenIddictValidationTransaction transaction)
            : base(transaction)
            => Configuration = new();

        /// <summary>
        /// Gets or sets the request.
        /// </summary>
        public OpenIddictRequest Request
        {
            get => Transaction.Request!;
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
    }

    /// <summary>
    /// Represents an event called for each request to the JSON Web Key Set endpoint
    /// to give the user code a chance to add parameters to the JSON Web Key Set request.
    /// </summary>
    public sealed class PrepareJsonWebKeySetRequestContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="PrepareJsonWebKeySetRequestContext"/> class.
        /// </summary>
        public PrepareJsonWebKeySetRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each request to the JSON Web Key Set endpoint
    /// to send the JSON Web Key Set request to the remote authorization server.
    /// </summary>
    public sealed class ApplyJsonWebKeySetRequestContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ApplyJsonWebKeySetRequestContext"/> class.
        /// </summary>
        public ApplyJsonWebKeySetRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each JSON Web Key Set response
    /// to extract the response parameters from the server response.
    /// </summary>
    public sealed class ExtractJsonWebKeySetResponseContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ExtractJsonWebKeySetResponseContext"/> class.
        /// </summary>
        public ExtractJsonWebKeySetResponseContext(OpenIddictValidationTransaction transaction)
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
        /// Gets or sets the response, or <see langword="null"/> if it wasn't extracted yet.
        /// </summary>
        public OpenIddictResponse? Response
        {
            get => Transaction.Response;
            set => Transaction.Response = value;
        }
    }

    /// <summary>
    /// Represents an event called for each JSON Web Key Set response.
    /// </summary>
    public sealed class HandleJsonWebKeySetResponseContext : BaseExternalContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="HandleJsonWebKeySetResponseContext"/> class.
        /// </summary>
        public HandleJsonWebKeySetResponseContext(OpenIddictValidationTransaction transaction)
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
        /// Gets or sets the response.
        /// </summary>
        public OpenIddictResponse Response
        {
            get => Transaction.Response!;
            set => Transaction.Response = value;
        }

        /// <summary>
        /// Gets the security keys.
        /// </summary>
        public JsonWebKeySet SecurityKeys { get; } = new JsonWebKeySet();
    }

    /// <summary>
    /// Represents an event called for each request to the protected resource metadata endpoint to give
    /// the user code a chance to manually extract the protected resource metadata request from the ambient HTTP context.
    /// </summary>
    public sealed class ExtractProtectedResourceMetadataRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ExtractProtectedResourceMetadataRequestContext"/> class.
        /// </summary>
        public ExtractProtectedResourceMetadataRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each request to the protected resource metadata
    /// endpoint to determine if the request is valid and should continue to be processed.
    /// </summary>
    public sealed class ValidateProtectedResourceMetadataRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ValidateProtectedResourceMetadataRequestContext"/> class.
        /// </summary>
        public ValidateProtectedResourceMetadataRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each validated protected resource metadata
    /// request to allow the user code to decide how the request should be handled.
    /// </summary>
    public sealed class HandleProtectedResourceMetadataRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="HandleProtectedResourceMetadataRequestContext"/> class.
        /// </summary>
        public HandleProtectedResourceMetadataRequestContext(OpenIddictValidationTransaction transaction)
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
        /// Gets the additional parameters returned to the caller.
        /// </summary>
        public Dictionary<string, OpenIddictParameter> Metadata { get; } = new(StringComparer.Ordinal);

        /// <summary>
        /// Gets or sets the resource identifier.
        /// </summary>
        public Uri? Resource { get; set; }

        /// <summary>
        /// Gets the issuer identifiers of the authorization servers
        /// that can be used with this protected resource.
        /// </summary>
        public HashSet<Uri> AuthorizationServers { get; } = [];

        /// <summary>
        /// Gets or sets the JSON Web Key Set endpoint URI.
        /// </summary>
        public Uri? JsonWebKeySetEndpoint { get; set; }

        /// <summary>
        /// Gets the list of scopes that can be used to request access tokens for this protected resource.
        /// </summary>
        public HashSet<string> Scopes { get; } = new(StringComparer.Ordinal);

        /// <summary>
        /// Gets the list of methods supported for sending bearer tokens to this protected resource.
        /// </summary>
        public HashSet<string> BearerMethods { get; } = new(StringComparer.Ordinal);

        /// <summary>
        /// Gets the list of signing algorithms supported by this protected resource to sign resource responses.
        /// </summary>
        public HashSet<string> ResourceSigningAlgorithms { get; } = new(StringComparer.Ordinal);

        /// <summary>
        /// Gets or sets the human-readable name of the protected resource.
        /// </summary>
        public string? ResourceName { get; set; }

        /// <summary>
        /// Gets or sets the URI of a page containing human-readable information
        /// that developers might want or need to know when using the protected resource.
        /// </summary>
        public Uri? ResourceDocumentation { get; set; }

        /// <summary>
        /// Gets or sets the URI of a page containing human-readable information about the protected
        /// resource's requirements on how the client can use the data provided by the protected resource.
        /// </summary>
        public Uri? ResourcePolicyUri { get; set; }

        /// <summary>
        /// Gets or sets the URI of a page containing human-readable information
        /// about the protected resource's terms of service.
        /// </summary>
        public Uri? ResourceTermsOfServiceUri { get; set; }

        /// <summary>
        /// Gets or sets a boolean indicating whether the protected resource
        /// supports mutual-TLS client certificate-bound access tokens.
        /// </summary>
        public bool TlsClientCertificateBoundAccessTokens { get; set; }
    }

    /// <summary>
    /// Represents an event called before the protected resource metadata response is returned to the caller.
    /// </summary>
    public sealed class ApplyProtectedResourceMetadataResponseContext : BaseRequestContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ApplyProtectedResourceMetadataResponseContext"/> class.
        /// </summary>
        public ApplyProtectedResourceMetadataResponseContext(OpenIddictValidationTransaction transaction)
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
        /// Gets the error code returned to the caller.
        /// When the response indicates a successful response,
        /// this property returns <see langword="null"/>.
        /// </summary>
        public string? Error => Response.Error;
    }

    /// <summary>
    /// Represents an event called for each request to the JSON Web Key Set endpoint to give the user code
    /// a chance to manually extract the JSON Web Key Set request from the ambient HTTP context.
    /// </summary>
    public sealed class ExtractJsonWebKeySetRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ExtractJsonWebKeySetRequestContext"/> class.
        /// </summary>
        public ExtractJsonWebKeySetRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each request to the JSON Web Key Set endpoint
    /// to determine if the request is valid and should continue to be processed.
    /// </summary>
    public sealed class ValidateJsonWebKeySetRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ValidateJsonWebKeySetRequestContext"/> class.
        /// </summary>
        public ValidateJsonWebKeySetRequestContext(OpenIddictValidationTransaction transaction)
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
    /// Represents an event called for each validated JSON Web Key Set request
    /// to allow the user code to decide how the request should be handled.
    /// </summary>
    public sealed class HandleJsonWebKeySetRequestContext : BaseValidatingContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="HandleJsonWebKeySetRequestContext"/> class.
        /// </summary>
        public HandleJsonWebKeySetRequestContext(OpenIddictValidationTransaction transaction)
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
        /// Gets the list of JSON Web Keys exposed by the JSON Web Key Set endpoint.
        /// </summary>
        public List<JsonWebKey> Keys { get; } = [];
    }

    /// <summary>
    /// Represents an event called before the JSON Web Key Set response is returned to the caller.
    /// </summary>
    public sealed class ApplyJsonWebKeySetResponseContext : BaseRequestContext
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ApplyJsonWebKeySetResponseContext"/> class.
        /// </summary>
        public ApplyJsonWebKeySetResponseContext(OpenIddictValidationTransaction transaction)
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
        /// Gets the error code returned to the caller.
        /// When the response indicates a successful response,
        /// this property returns <see langword="null"/>.
        /// </summary>
        public string? Error => Response.Error;
    }
}
