/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Buffers.Text;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;

namespace OpenIddict.Validation;

public static partial class OpenIddictValidationHandlers
{
    public static class Discovery
    {
        public static ImmutableArray<OpenIddictValidationHandlerDescriptor> DefaultHandlers { get; } =
        [
            /*
             * Configuration response handling:
             */
            ValidateWellKnownConfigurationParameters.Descriptor,
            HandleConfigurationErrorResponse.Descriptor,
            ValidateIssuer.Descriptor,
            ExtractJsonWebKeySetEndpoint.Descriptor,
            ExtractIntrospectionEndpoint.Descriptor,
            ExtractMtlsIntrospectionEndpoint.Descriptor,
            ExtractIntrospectionEndpointClientAuthenticationMethods.Descriptor,

            /*
             * JSON Web Key Set response handling:
             */
            ValidateWellKnownJsonWebKeySetParameters.Descriptor,
            HandleJsonWebKeySetErrorResponse.Descriptor,
            ExtractSigningKeys.Descriptor,

            /*
             * Protected resource metadata request top-level processing:
             */
            ExtractProtectedResourceMetadataRequest.Descriptor,
            ValidateProtectedResourceMetadataRequest.Descriptor,
            HandleProtectedResourceMetadataRequest.Descriptor,
            ApplyProtectedResourceMetadataResponse<ProcessErrorContext>.Descriptor,
            ApplyProtectedResourceMetadataResponse<ProcessRequestContext>.Descriptor,

            /*
             * Protected resource metadata request handling:
             */
            AttachResource.Descriptor,
            AttachAuthorizationServers.Descriptor,
            AttachEndpoints.Descriptor,
            AttachScopes.Descriptor,
            AttachSecurityRequirements.Descriptor,

            /*
             * JSON Web Key Set request top-level processing:
             */
            ExtractJsonWebKeySetRequest.Descriptor,
            ValidateJsonWebKeySetRequest.Descriptor,
            HandleJsonWebKeySetRequest.Descriptor,
            ApplyJsonWebKeySetResponse<ProcessErrorContext>.Descriptor,
            ApplyJsonWebKeySetResponse<ProcessRequestContext>.Descriptor,

            /*
             * JSON Web Key Set request handling:
             */
            AttachEncryptionKeys.Descriptor,
            AttachSigningKeys.Descriptor
        ];

        /// <summary>
        /// Contains the logic responsible for validating the well-known parameters contained in the configuration response.
        /// </summary>
        public sealed class ValidateWellKnownConfigurationParameters : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<ValidateWellKnownConfigurationParameters>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                foreach (var parameter in context.Response.GetParameters())
                {
                    if (!ValidateParameterType(parameter.Key, parameter.Value))
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.FormatID2107(parameter.Key),
                            uri: SR.FormatID8000(SR.ID2107));

                        return ValueTask.CompletedTask;
                    }
                }

                return ValueTask.CompletedTask;

                // Note: in the typical case, the response parameters should be deserialized from a
                // JSON response and thus natively stored as System.Text.Json.JsonElement instances.
                //
                // In the rare cases where the underlying value wouldn't be a JsonElement instance
                // (e.g when custom parameters are manually added to the response), the static
                // conversion operator would take care of converting the underlying value to a
                // JsonElement instance using the same value type as the original parameter value.
                static bool ValidateParameterType(string name, OpenIddictParameter value) => name switch
                {
                    // Error parameters MUST be formatted as unique strings:
                    Parameters.Error or Parameters.ErrorDescription or Parameters.ErrorUri
                        => ((JsonElement) value).ValueKind is JsonValueKind.String,

                    // The following parameters MUST be formatted as unique strings:
                    Metadata.IntrospectionEndpoint or
                    Metadata.Issuer
                        => ((JsonElement) value).ValueKind is JsonValueKind.String,

                    // The following parameters MUST be formatted as arrays of strings:
                    Metadata.IntrospectionEndpointAuthMethodsSupported
                        => ((JsonElement) value) is JsonElement element &&
                            element.ValueKind is JsonValueKind.Array &&
                            OpenIddictHelpers.ValidateArrayElements(element, JsonValueKind.String),

                    // The following parameters MUST be formatted as JSON objects and only contain string values:
                    Metadata.MtlsEndpointAliases
                        => ((JsonElement) value) is JsonElement element &&
                            element.ValueKind is JsonValueKind.Object &&
                            OpenIddictHelpers.ValidateObjectElements(element, JsonValueKind.String),

                    // Parameters that are not in the well-known list can be of any type.
                    _ => true
                };
            }
        }

        /// <summary>
        /// Contains the logic responsible for surfacing potential errors from the configuration response.
        /// </summary>
        public sealed class HandleConfigurationErrorResponse : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<HandleConfigurationErrorResponse>()
                    .SetOrder(ValidateWellKnownConfigurationParameters.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the specification doesn't define a standard way to return an error other than
                // returning a 4xx status code. That said, some implementations are known to return
                // JSON payloads similar to standard errored token responses. For more information, see
                // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationResponse.
                if (!string.IsNullOrEmpty(context.Response.Error))
                {
                    context.Logger.LogInformation(6203, SR.GetResourceString(SR.ID6203), context.Response);

                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2144),
                        uri: SR.FormatID8000(SR.ID2144));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting the issuer from the discovery document.
        /// </summary>
        public sealed class ValidateIssuer : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<ValidateIssuer>()
                    .SetOrder(HandleConfigurationErrorResponse.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the issuer returned in the discovery document must exactly match the URI used to access it.
                // See https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation.

                var issuer = (string?) context.Response[Metadata.Issuer];
                if (string.IsNullOrEmpty(issuer))
                {
                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2096),
                        uri: SR.FormatID8000(SR.ID2096));

                    return ValueTask.CompletedTask;
                }

                if (!Uri.TryCreate(issuer, UriKind.Absolute, out Uri? uri))
                {
                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2097),
                        uri: SR.FormatID8000(SR.ID2097));

                    return ValueTask.CompletedTask;
                }

                // Ensure the issuer matches the expected value.
                if (uri != context.Options.Issuer)
                {
                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2098),
                        uri: SR.FormatID8000(SR.ID2098));

                    return ValueTask.CompletedTask;
                }

                context.Configuration.Issuer = uri;

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting the JSON Web Key Set endpoint URI from the discovery document.
        /// </summary>
        public sealed class ExtractJsonWebKeySetEndpoint : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<ExtractJsonWebKeySetEndpoint>()
                    .SetOrder(ValidateIssuer.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the jwks_uri node is required by the OpenID Connect discovery specification.
                // See https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation.
                var endpoint = (string?) context.Response[Metadata.JwksUri];
                if (string.IsNullOrEmpty(endpoint))
                {
                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2099),
                        uri: SR.FormatID8000(SR.ID2099));

                    return ValueTask.CompletedTask;
                }

                if (!Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri) || OpenIddictHelpers.IsImplicitFileUri(uri))
                {
                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.FormatID2100(Metadata.JwksUri),
                        uri: SR.FormatID8000(SR.ID2100));

                    return ValueTask.CompletedTask;
                }

                context.Configuration.JsonWebKeySetUri = uri;

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting the introspection endpoint URI from the discovery document.
        /// </summary>
        public sealed class ExtractIntrospectionEndpoint : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<ExtractIntrospectionEndpoint>()
                    .SetOrder(ExtractJsonWebKeySetEndpoint.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var endpoint = (string?) context.Response[Metadata.IntrospectionEndpoint];
                if (!string.IsNullOrEmpty(endpoint))
                {
                    if (!Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri) || OpenIddictHelpers.IsImplicitFileUri(uri))
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.FormatID2100(Metadata.IntrospectionEndpoint),
                            uri: SR.FormatID8000(SR.ID2100));

                        return ValueTask.CompletedTask;
                    }

                    context.Configuration.IntrospectionEndpoint = uri;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting the mTLS-enabled
        /// introspection endpoint URI from the discovery document.
        /// </summary>
        public sealed class ExtractMtlsIntrospectionEndpoint : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<ExtractMtlsIntrospectionEndpoint>()
                    .SetOrder(ExtractIntrospectionEndpoint.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: as recommended by the specification, values present in the "mtls_endpoint_aliases" node
                // that can't be recognized as OAuth 2.0 endpoints or are not valid URIs are simply ignored.
                var endpoint = (string?) context.Response[Metadata.MtlsEndpointAliases]?[Metadata.IntrospectionEndpoint];
                if (Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri) && !OpenIddictHelpers.IsImplicitFileUri(uri))
                {
                    context.Configuration.MtlsIntrospectionEndpoint = uri;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting the authentication methods
        /// supported by the introspection endpoint from the discovery document.
        /// </summary>
        public sealed class ExtractIntrospectionEndpointClientAuthenticationMethods : IOpenIddictValidationHandler<HandleConfigurationResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleConfigurationResponseContext>()
                    .UseSingletonHandler<ExtractIntrospectionEndpointClientAuthenticationMethods>()
                    .SetOrder(ExtractMtlsIntrospectionEndpoint.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleConfigurationResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Resolve the client authentication methods supported by the introspection endpoint, if available.
                foreach (var method in (ImmutableArray<string?>?) context.Response[Metadata.IntrospectionEndpointAuthMethodsSupported] ?? [])
                {
                    if (!string.IsNullOrEmpty(method))
                    {
                        context.Configuration.IntrospectionEndpointAuthMethodsSupported.Add(method);
                    }
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating the well-known parameters contained in the JSON Web Key Set response.
        /// </summary>
        public sealed class ValidateWellKnownJsonWebKeySetParameters : IOpenIddictValidationHandler<HandleJsonWebKeySetResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleJsonWebKeySetResponseContext>()
                    .UseSingletonHandler<ValidateWellKnownJsonWebKeySetParameters>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleJsonWebKeySetResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                foreach (var parameter in context.Response.GetParameters())
                {
                    if (!ValidateParameterType(parameter.Key, parameter.Value))
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.FormatID2107(parameter.Key),
                            uri: SR.FormatID8000(SR.ID2107));

                        return ValueTask.CompletedTask;
                    }
                }

                return ValueTask.CompletedTask;

                // Note: in the typical case, the response parameters should be deserialized from a
                // JSON response and thus natively stored as System.Text.Json.JsonElement instances.
                //
                // In the rare cases where the underlying value wouldn't be a JsonElement instance
                // (e.g when custom parameters are manually added to the response), the static
                // conversion operator would take care of converting the underlying value to a
                // JsonElement instance using the same value type as the original parameter value.
                static bool ValidateParameterType(string name, OpenIddictParameter value) => name switch
                {
                    // Error parameters MUST be formatted as unique strings:
                    Parameters.Error or Parameters.ErrorDescription or Parameters.ErrorUri
                        => ((JsonElement) value).ValueKind is JsonValueKind.String,

                    // The following parameters MUST be formatted as arrays of objects:
                    JsonWebKeySetParameterNames.Keys => ((JsonElement) value) is JsonElement element &&
                        element.ValueKind is JsonValueKind.Array &&
                        OpenIddictHelpers.ValidateArrayElements(element, JsonValueKind.Object),

                    // Parameters that are not in the well-known list can be of any type.
                    _ => true
                };
            }
        }

        /// <summary>
        /// Contains the logic responsible for surfacing potential errors from the JSON Web Key Set response.
        /// </summary>
        public sealed class HandleJsonWebKeySetErrorResponse : IOpenIddictValidationHandler<HandleJsonWebKeySetResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleJsonWebKeySetResponseContext>()
                    .UseSingletonHandler<HandleJsonWebKeySetErrorResponse>()
                    .SetOrder(ValidateWellKnownJsonWebKeySetParameters.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleJsonWebKeySetResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the specification doesn't define a standard way to return an error other than
                // returning a 4xx status code. That said, some implementations are known to return
                // JSON payloads similar to standard errored token responses. For more information, see
                // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationResponse.
                if (!string.IsNullOrEmpty(context.Response.Error))
                {
                    context.Logger.LogInformation(6204, SR.GetResourceString(SR.ID6204), context.Response);

                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2145),
                        uri: SR.FormatID8000(SR.ID2145));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting the signing keys from the JSON Web Key Set document.
        /// </summary>
        public sealed class ExtractSigningKeys : IOpenIddictValidationHandler<HandleJsonWebKeySetResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleJsonWebKeySetResponseContext>()
                    .UseSingletonHandler<ExtractSigningKeys>()
                    .SetOrder(HandleJsonWebKeySetErrorResponse.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleJsonWebKeySetResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var keys = context.Response[JsonWebKeySetParameterNames.Keys]?.GetUnnamedParameters();
                if (keys is not { Count: > 0 })
                {
                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.FormatID2102(JsonWebKeySetParameterNames.Keys),
                        uri: SR.FormatID8000(SR.ID2102));

                    return ValueTask.CompletedTask;
                }

                for (var index = 0; index < keys.Count; index++)
                {
                    // Note: the "use" parameter is defined as optional by the JSON Web Key Set specification
                    // but is required by the OpenID Connect discovery specification if both signing
                    // and encryption keys are present in the returned list. If the "use" parameter
                    // is not explicitly specified or has an empty value, assume it is a signing key.
                    //
                    // For more information, see https://www.rfc-editor.org/rfc/rfc7517#section-4.2
                    // and https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata.
                    var use = (string?) keys[index][JsonWebKeyParameterNames.Use];
                    if (string.IsNullOrEmpty(use))
                    {
                        use = JsonWebKeyUseNames.Sig;
                    }

                    // Ignore security keys that are not used for signing.
                    if (!string.Equals(use, JsonWebKeyUseNames.Sig, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var key = (string?) keys[index][JsonWebKeyParameterNames.Kty] switch
                    {
                        JsonWebAlgorithmsKeyTypes.Akp => new JsonWebKey
                        {
                            Kty = JsonWebAlgorithmsKeyTypes.Akp,
                            Alg = (string?) keys[index][JsonWebKeyParameterNames.Alg],
                            Pub = (string?) keys[index][JsonWebKeyParameterNames.Pub]
                        },

                        JsonWebAlgorithmsKeyTypes.EllipticCurve => new JsonWebKey
                        {
                            Kty = JsonWebAlgorithmsKeyTypes.EllipticCurve,
                            Crv = (string?) keys[index][JsonWebKeyParameterNames.Crv],
                            X = (string?) keys[index][JsonWebKeyParameterNames.X],
                            Y = (string?) keys[index][JsonWebKeyParameterNames.Y]
                        },

                        JsonWebAlgorithmsKeyTypes.RSA => new JsonWebKey
                        {
                            Kty = JsonWebAlgorithmsKeyTypes.RSA,
                            E = (string?) keys[index][JsonWebKeyParameterNames.E],
                            N = (string?) keys[index][JsonWebKeyParameterNames.N]
                        },

                        _ => null
                    };

                    if (key is null)
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.GetResourceString(SR.ID2103),
                            uri: SR.FormatID8000(SR.ID2103));

                        return ValueTask.CompletedTask;
                    }

                    // If the key is an AKP key, ensure the mandatory parameters are all present.
                    if (string.Equals(key.Kty, JsonWebAlgorithmsKeyTypes.Akp, StringComparison.Ordinal) &&
                       (string.IsNullOrEmpty(key.Alg) || string.IsNullOrEmpty(key.Pub)))
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.GetResourceString(SR.ID2104),
                            uri: SR.FormatID8000(SR.ID2104));

                        return ValueTask.CompletedTask;
                    }

                    // If the key is an EC key, ensure the mandatory parameters are all present.
                    if (string.Equals(key.Kty, JsonWebAlgorithmsKeyTypes.EllipticCurve, StringComparison.Ordinal) &&
                       (string.IsNullOrEmpty(key.Crv) || string.IsNullOrEmpty(key.X) || string.IsNullOrEmpty(key.Y)))
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.GetResourceString(SR.ID2104),
                            uri: SR.FormatID8000(SR.ID2104));

                        return ValueTask.CompletedTask;
                    }

                    // If the key is a RSA key, ensure the mandatory parameters are all present.
                    if (string.Equals(key.Kty, JsonWebAlgorithmsKeyTypes.RSA, StringComparison.Ordinal) &&
                       (string.IsNullOrEmpty(key.E) || string.IsNullOrEmpty(key.N)))
                    {
                        context.Reject(
                            error: Errors.ServerError,
                            description: SR.GetResourceString(SR.ID2104),
                            uri: SR.FormatID8000(SR.ID2104));

                        return ValueTask.CompletedTask;
                    }

                    key.KeyId = (string?) keys[index][JsonWebKeyParameterNames.Kid];
                    key.X5t = (string?) keys[index][JsonWebKeyParameterNames.X5t];
                    key.X5tS256 = (string?) keys[index][JsonWebKeyParameterNames.X5tS256];

                    if (keys[index].TryGetNamedParameter(JsonWebKeyParameterNames.X5c, out var chain))
                    {
                        foreach (string? certificate in chain.GetUnnamedParameters())
                        {
                            if (string.IsNullOrEmpty(certificate))
                            {
                                continue;
                            }

                            key.X5c.Add(certificate);
                        }
                    }

                    context.SecurityKeys.Keys.Add(key);
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting protected resource
        /// metadata requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ExtractProtectedResourceMetadataRequest : IOpenIddictValidationHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public ExtractProtectedResourceMetadataRequest(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireProtectedResourceMetadataRequest>()
                    .UseSingletonHandler<ExtractProtectedResourceMetadataRequest>()
                    .SetOrder(100_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ExtractProtectedResourceMetadataRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                if (notification.IsRejected)
                {
                    context.Reject(
                        error: notification.Error ?? Errors.InvalidRequest,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }

                if (notification.Request is null)
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0538));
                }

                context.Logger.LogInformation(6318, SR.GetResourceString(SR.ID6318), notification.Request);
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating protected resource
        /// metadata requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ValidateProtectedResourceMetadataRequest : IOpenIddictValidationHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public ValidateProtectedResourceMetadataRequest(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireProtectedResourceMetadataRequest>()
                    .UseSingletonHandler<ValidateProtectedResourceMetadataRequest>()
                    .SetOrder(ExtractProtectedResourceMetadataRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ValidateProtectedResourceMetadataRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                if (notification.IsRejected)
                {
                    context.Reject(
                        error: notification.Error ?? Errors.InvalidRequest,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }

                context.Logger.LogInformation(6319, SR.GetResourceString(SR.ID6319));
            }
        }

        /// <summary>
        /// Contains the logic responsible for handling protected resource
        /// metadata requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class HandleProtectedResourceMetadataRequest : IOpenIddictValidationHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public HandleProtectedResourceMetadataRequest(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireProtectedResourceMetadataRequest>()
                    .UseSingletonHandler<HandleProtectedResourceMetadataRequest>()
                    .SetOrder(ValidateProtectedResourceMetadataRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new HandleProtectedResourceMetadataRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                if (notification.IsRejected)
                {
                    context.Reject(
                        error: notification.Error ?? Errors.InvalidRequest,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }

                var response = new OpenIddictResponse
                {
                    [Metadata.Resource] = notification.Resource?.AbsoluteUri,
                    [Metadata.AuthorizationServers] = notification.AuthorizationServers
                        .Select(static uri => uri.AbsoluteUri)
                        .ToImmutableArray<string?>(),
                    [Metadata.JwksUri] = notification.JsonWebKeySetEndpoint?.AbsoluteUri,
                    [Metadata.ScopesSupported] = notification.Scopes.ToImmutableArray<string?>(),
                    [Metadata.BearerMethodsSupported] = notification.BearerMethods.ToImmutableArray<string?>(),
                    [Metadata.ResourceSigningAlgValuesSupported] = notification.ResourceSigningAlgorithms.ToImmutableArray<string?>(),
                    [Metadata.ResourceName] = notification.ResourceName,
                    [Metadata.ResourceDocumentation] = notification.ResourceDocumentation?.AbsoluteUri,
                    [Metadata.ResourcePolicyUri] = notification.ResourcePolicyUri?.AbsoluteUri,
                    [Metadata.ResourceTosUri] = notification.ResourceTermsOfServiceUri?.AbsoluteUri,
                    [Metadata.TlsClientCertificateBoundAccessTokens] = notification.TlsClientCertificateBoundAccessTokens
                };

                foreach (var metadata in notification.Metadata)
                {
                    response.SetParameter(metadata.Key, metadata.Value);
                }

                context.Transaction.Response = response;
            }
        }

        /// <summary>
        /// Contains the logic responsible for processing protected resource
        /// metadata responses and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ApplyProtectedResourceMetadataResponse<TContext> : IOpenIddictValidationHandler<TContext>
            where TContext : BaseRequestContext
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public ApplyProtectedResourceMetadataResponse(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<TContext>()
                    .AddFilter<RequireProtectedResourceMetadataRequest>()
                    .UseSingletonHandler<ApplyProtectedResourceMetadataResponse<TContext>>()
                    .SetOrder(500_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(TContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ApplyProtectedResourceMetadataResponseContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                throw new InvalidOperationException(SR.GetResourceString(SR.ID0539));
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the resource identifier to the protected resource metadata document.
        /// </summary>
        public sealed class AttachResource : IOpenIddictValidationHandler<HandleProtectedResourceMetadataRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleProtectedResourceMetadataRequestContext>()
                    .UseSingletonHandler<AttachResource>()
                    .SetOrder(int.MaxValue - 100_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleProtectedResourceMetadataRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                context.Resource ??= (context.Options.Resource ?? context.BaseUri) switch
                {
                    { IsAbsoluteUri: true } uri => uri,

                    // Throw an exception if the resource identifier cannot be retrieved or is not valid.
                    _ => throw new InvalidOperationException(SR.GetResourceString(SR.ID0542))
                };

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the authorization servers to the protected resource metadata document.
        /// </summary>
        public sealed class AttachAuthorizationServers : IOpenIddictValidationHandler<HandleProtectedResourceMetadataRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleProtectedResourceMetadataRequestContext>()
                    .UseSingletonHandler<AttachAuthorizationServers>()
                    .SetOrder(AttachResource.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(HandleProtectedResourceMetadataRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // If authorization servers were explicitly attached by a custom handler, don't override them.
                if (context.AuthorizationServers.Count is not 0)
                {
                    return;
                }

                OpenIddictConfiguration configuration;

                try
                {
                    // Note: the issuer may not be present in the options (e.g when the issuer is retrieved
                    // from the server configuration or when it is dynamically inferred from the current
                    // request when the validation stack is used with the server integration). To ensure
                    // the correct value is returned, the issuer is always resolved from the configuration.
                    configuration = await context.Options.ConfigurationManager
                        .GetConfigurationAsync(context.CancellationToken)
                        .WaitAsync(context.CancellationToken)
                        ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0140));
                }

                catch (OperationCanceledException) when (context.CancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
                {
                    context.Logger.LogError(6219, exception, SR.GetResourceString(SR.ID6219));

                    context.Reject(
                        error: Errors.ServerError,
                        description: SR.GetResourceString(SR.ID2170),
                        uri: SR.FormatID8000(SR.ID2170));

                    return;
                }

                // Note: the same logic as the one used to validate the "iss" claim of the received tokens
                // is used here: if the issuer was not explicitly set, the base URI is used as a fallback.
                if ((configuration.Issuer ?? context.BaseUri) is { IsAbsoluteUri: true } issuer)
                {
                    context.AuthorizationServers.Add(issuer);
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the endpoint URIs to the protected resource metadata document.
        /// </summary>
        public sealed class AttachEndpoints : IOpenIddictValidationHandler<HandleProtectedResourceMetadataRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleProtectedResourceMetadataRequestContext>()
                    .UseSingletonHandler<AttachEndpoints>()
                    .SetOrder(AttachAuthorizationServers.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleProtectedResourceMetadataRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: while OpenIddict allows specifying multiple endpoint URIs, the OAuth 2.0
                // protected resource metadata specification only allows a single URI per endpoint.
                context.JsonWebKeySetEndpoint ??= OpenIddictHelpers.CreateAbsoluteUri(
                    context.BaseUri, context.Options.JsonWebKeySetEndpointUris.FirstOrDefault());

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the supported scopes to the protected resource metadata document.
        /// </summary>
        public sealed class AttachScopes : IOpenIddictValidationHandler<HandleProtectedResourceMetadataRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleProtectedResourceMetadataRequestContext>()
                    .UseSingletonHandler<AttachScopes>()
                    .SetOrder(AttachEndpoints.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleProtectedResourceMetadataRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                context.Scopes.UnionWith(context.Options.Scopes);

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the security requirements to the protected resource metadata document.
        /// </summary>
        public sealed class AttachSecurityRequirements : IOpenIddictValidationHandler<HandleProtectedResourceMetadataRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleProtectedResourceMetadataRequestContext>()
                    .UseSingletonHandler<AttachSecurityRequirements>()
                    .SetOrder(AttachScopes.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleProtectedResourceMetadataRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the OpenIddict validation stack natively supports validating mutual-TLS client
                // certificate-bound access tokens: if an access token contains a "cnf" claim with a
                // "x5t#S256" node, the thumbprint of the client certificate is automatically compared.
                context.TlsClientCertificateBoundAccessTokens = true;

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting JSON Web Key Set requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ExtractJsonWebKeySetRequest : IOpenIddictValidationHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public ExtractJsonWebKeySetRequest(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireJsonWebKeySetRequest>()
                    .UseSingletonHandler<ExtractJsonWebKeySetRequest>()
                    .SetOrder(100_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ExtractJsonWebKeySetRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                if (notification.IsRejected)
                {
                    context.Reject(
                        error: notification.Error ?? Errors.InvalidRequest,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }

                if (notification.Request is null)
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0540));
                }

                context.Logger.LogInformation(6068, SR.GetResourceString(SR.ID6068), notification.Request);
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating JSON Web Key Set requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ValidateJsonWebKeySetRequest : IOpenIddictValidationHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public ValidateJsonWebKeySetRequest(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireJsonWebKeySetRequest>()
                    .UseSingletonHandler<ValidateJsonWebKeySetRequest>()
                    .SetOrder(ExtractJsonWebKeySetRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ValidateJsonWebKeySetRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                if (notification.IsRejected)
                {
                    context.Reject(
                        error: notification.Error ?? Errors.InvalidRequest,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }

                context.Logger.LogInformation(6069, SR.GetResourceString(SR.ID6069));
            }
        }

        /// <summary>
        /// Contains the logic responsible for handling JSON Web Key Set requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class HandleJsonWebKeySetRequest : IOpenIddictValidationHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public HandleJsonWebKeySetRequest(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireJsonWebKeySetRequest>()
                    .UseSingletonHandler<HandleJsonWebKeySetRequest>()
                    .SetOrder(ValidateJsonWebKeySetRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new HandleJsonWebKeySetRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                if (notification.IsRejected)
                {
                    context.Reject(
                        error: notification.Error ?? Errors.InvalidRequest,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }

                List<JsonObject> keys = [];

                for (var index = 0; index < notification.Keys.Count; index++)
                {
                    // Ensure a key type has been provided.
                    // See https://tools.ietf.org/html/rfc7517#section-4.1
                    if (string.IsNullOrEmpty(notification.Keys[index].Kty))
                    {
                        context.Logger.LogWarning(6070, SR.GetResourceString(SR.ID6070), JsonWebKeyParameterNames.Kty);

                        continue;
                    }

                    // Important: the JSON Web Keys returned to the caller MUST NOT
                    // include ANY parameter containing private key material.

                    var key = new JsonObject();

                    if (!string.IsNullOrEmpty(notification.Keys[index].Kid))
                    {
                        key[JsonWebKeyParameterNames.Kid] = notification.Keys[index].Kid;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].Use))
                    {
                        key[JsonWebKeyParameterNames.Use] = notification.Keys[index].Use;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].Kty))
                    {
                        key[JsonWebKeyParameterNames.Kty] = notification.Keys[index].Kty;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].Alg))
                    {
                        key[JsonWebKeyParameterNames.Alg] = notification.Keys[index].Alg;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].Crv))
                    {
                        key[JsonWebKeyParameterNames.Crv] = notification.Keys[index].Crv;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].E))
                    {
                        key[JsonWebKeyParameterNames.E] = notification.Keys[index].E;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].N))
                    {
                        key[JsonWebKeyParameterNames.N] = notification.Keys[index].N;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].X))
                    {
                        key[JsonWebKeyParameterNames.X] = notification.Keys[index].X;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].Y))
                    {
                        key[JsonWebKeyParameterNames.Y] = notification.Keys[index].Y;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].Pub))
                    {
                        key[JsonWebKeyParameterNames.Pub] = notification.Keys[index].Pub;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].X5t))
                    {
                        key[JsonWebKeyParameterNames.X5t] = notification.Keys[index].X5t;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].X5tS256))
                    {
                        key[JsonWebKeyParameterNames.X5tS256] = notification.Keys[index].X5tS256;
                    }

                    if (!string.IsNullOrEmpty(notification.Keys[index].X5u))
                    {
                        key[JsonWebKeyParameterNames.X5u] = notification.Keys[index].X5u;
                    }

                    if (notification.Keys[index].KeyOps.Count is not 0)
                    {
                        key[JsonWebKeyParameterNames.KeyOps] = new JsonArray([.. notification.Keys[index].KeyOps]);
                    }

                    if (notification.Keys[index].X5c.Count is not 0)
                    {
                        key[JsonWebKeyParameterNames.X5c] = new JsonArray([.. notification.Keys[index].X5c]);
                    }

                    keys.Add(key);
                }

                // Note: AddParameter() is used here to ensure the mandatory "keys" node
                // is returned to the caller, even if the key set doesn't expose any key.
                // See https://tools.ietf.org/html/rfc7517#section-5 for more information.
                var response = new OpenIddictResponse();
                response.AddParameter(Parameters.Keys, new JsonArray([.. keys]));

                context.Transaction.Response = response;
            }
        }

        /// <summary>
        /// Contains the logic responsible for processing JSON Web Key Set responses and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ApplyJsonWebKeySetResponse<TContext> : IOpenIddictValidationHandler<TContext>
            where TContext : BaseRequestContext
        {
            private readonly IOpenIddictValidationDispatcher _dispatcher;

            public ApplyJsonWebKeySetResponse(IOpenIddictValidationDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<TContext>()
                    .AddFilter<RequireJsonWebKeySetRequest>()
                    .UseSingletonHandler<ApplyJsonWebKeySetResponse<TContext>>()
                    .SetOrder(500_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(TContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ApplyJsonWebKeySetResponseContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled)
                {
                    context.HandleRequest();
                    return;
                }

                if (notification.IsRequestSkipped)
                {
                    context.SkipRequest();
                    return;
                }

                throw new InvalidOperationException(SR.GetResourceString(SR.ID0541));
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the public part of the
        /// asymmetric encryption keys to the JSON Web Key Set document so that authorization
        /// servers can use them to encrypt the access tokens issued for this resource server.
        /// </summary>
        public sealed class AttachEncryptionKeys : IOpenIddictValidationHandler<HandleJsonWebKeySetRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleJsonWebKeySetRequestContext>()
                    .UseSingletonHandler<AttachEncryptionKeys>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleJsonWebKeySetRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                foreach (var credentials in context.Options.EncryptionCredentials)
                {
                    // Important: symmetric keys MUST NEVER be exposed via the JSON Web Key Set endpoint.
                    if (!credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.RsaOAEP))
                    {
                        context.Logger.LogInformation(6320, SR.GetResourceString(SR.ID6320), credentials.Key.GetType().Name);

                        continue;
                    }

                    if (!TryGetRSAParameters(credentials.Key, out RSAParameters parameters))
                    {
                        context.Logger.LogWarning(6321, SR.GetResourceString(SR.ID6321), credentials.Key.GetType().Name);

                        continue;
                    }

                    Debug.Assert(parameters.Exponent is not null && parameters.Modulus is not null, SR.GetResourceString(SR.ID4003));

                    // Important: the JSON Web Keys returned to the caller MUST NOT
                    // include ANY parameter containing private key material.
                    var key = new JsonWebKey
                    {
                        Use = JsonWebKeyUseNames.Enc,
                        Kty = JsonWebAlgorithmsKeyTypes.RSA,

                        // Resolve the JWA identifier from the algorithm specified in the credentials.
                        Alg = credentials.Alg switch
                        {
                            SecurityAlgorithms.RsaOAEP or SecurityAlgorithms.RsaOaepKeyWrap => SecurityAlgorithms.RsaOAEP,

                            _ => null
                        },

                        // Use the key identifier specified in the encryption credentials.
                        Kid = credentials.Key.KeyId,

                        // Note: both E and N must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7518#section-6.3.1.1.
                        E = Base64Url.EncodeToString(parameters.Exponent),
                        N = Base64Url.EncodeToString(parameters.Modulus)
                    };

                    // If the encryption key is embedded in a X.509 certificate, set
                    // the x5t and x5c parameters using the certificate details.
                    if (credentials.Key is X509SecurityKey { Certificate: X509Certificate2 certificate })
                    {
                        // x5t must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7517#section-4.8.
                        key.X5t = Base64Url.EncodeToString(certificate.GetCertHash());

                        // x5t#S256 must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7517#section-4.9.
                        key.X5tS256 = Base64Url.EncodeToString(certificate.GetCertHash(HashAlgorithmName.SHA256));

                        // Unlike E or N, the certificates contained in x5c
                        // must be base64-encoded and not base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7517#section-4.7.
                        key.X5c.Add(Convert.ToBase64String(certificate.RawData));
                    }

                    context.Keys.Add(key);
                }

                return ValueTask.CompletedTask;

                // Note: IdentityModel 5+ doesn't expose a method allowing to retrieve the underlying algorithm
                // from a generic security key. To work around this limitation, this local function tries to
                // cast the security key to the built-in IdentityModel types to extract the required instance.
                //
                // See https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/issues/395.
                static bool TryGetRSAParameters(SecurityKey key, out RSAParameters parameters)
                {
                    switch (key)
                    {
                        case X509SecurityKey { PublicKey: RSA algorithm }:
                            parameters = algorithm.ExportParameters(includePrivateParameters: false);
                            return true;

                        case RsaSecurityKey { Rsa: RSA algorithm }:
                            parameters = algorithm.ExportParameters(includePrivateParameters: false);
                            return true;

                        // Note: the private parameters are deliberately not copied to prevent them from being exposed.
                        case RsaSecurityKey { Parameters: RSAParameters value }:
                            parameters = new RSAParameters { Exponent = value.Exponent, Modulus = value.Modulus };
                            return true;

                        default:
                            parameters = default;
                            return false;
                    }
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the public part of the
        /// asymmetric signing keys to the JSON Web Key Set document.
        /// </summary>
        public sealed class AttachSigningKeys : IOpenIddictValidationHandler<HandleJsonWebKeySetRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
                = OpenIddictValidationHandlerDescriptor.CreateBuilder<HandleJsonWebKeySetRequestContext>()
                    .UseSingletonHandler<AttachSigningKeys>()
                    .SetOrder(AttachEncryptionKeys.Descriptor.Order + 1_000)
                    .SetType(OpenIddictValidationHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleJsonWebKeySetRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                foreach (var credentials in context.Options.SigningCredentials)
                {
                    // Important: symmetric keys MUST NEVER be exposed via the JSON Web Key Set endpoint.
                    if (!credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha256) &&
                        !credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha384) &&
                        !credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha512) &&
                        !credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.RsaSha256)   &&
                        !credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.RsaSsaPssSha256))
                    {
                        context.Logger.LogInformation(6071, SR.GetResourceString(SR.ID6071), credentials.Key.GetType().Name);

                        continue;
                    }

                    // Important: the JSON Web Keys returned to the caller MUST NOT
                    // include ANY parameter containing private key material.
                    var key = new JsonWebKey
                    {
                        Use = JsonWebKeyUseNames.Sig,

                        // Resolve the JWA identifier from the algorithm specified in the credentials.
                        Alg = credentials.Algorithm switch
                        {
                            SecurityAlgorithms.EcdsaSha256 or SecurityAlgorithms.EcdsaSha256Signature
                                => SecurityAlgorithms.EcdsaSha256,
                            SecurityAlgorithms.EcdsaSha384 or SecurityAlgorithms.EcdsaSha384Signature
                                => SecurityAlgorithms.EcdsaSha384,
                            SecurityAlgorithms.EcdsaSha512 or SecurityAlgorithms.EcdsaSha512Signature
                                => SecurityAlgorithms.EcdsaSha512,

                            SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSha256Signature
                                => SecurityAlgorithms.RsaSha256,
                            SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.RsaSha384Signature
                                => SecurityAlgorithms.RsaSha384,
                            SecurityAlgorithms.RsaSha512 or SecurityAlgorithms.RsaSha512Signature
                                => SecurityAlgorithms.RsaSha512,

                            SecurityAlgorithms.RsaSsaPssSha256 or SecurityAlgorithms.RsaSsaPssSha256Signature
                                => SecurityAlgorithms.RsaSsaPssSha256,
                            SecurityAlgorithms.RsaSsaPssSha384 or SecurityAlgorithms.RsaSsaPssSha384Signature
                                => SecurityAlgorithms.RsaSsaPssSha384,
                            SecurityAlgorithms.RsaSsaPssSha512 or SecurityAlgorithms.RsaSsaPssSha512Signature
                                => SecurityAlgorithms.RsaSsaPssSha512,

                            _ => null
                        },

                        // Use the key identifier specified in the signing credentials.
                        Kid = credentials.Kid
                    };

                    if (credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha256) ||
                        credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha384) ||
                        credentials.Key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha512))
                    {
                        if (!TryGetECParameters(credentials.Key, out var parameters))
                        {
                            context.Logger.LogWarning(6074, SR.GetResourceString(SR.ID6074), credentials.Key.GetType().Name);

                            continue;
                        }

                        // Warning: on .NET Framework 4.x, exported ECParameters generally have a null OID
                        // value attached. To work around this limitation, both the raw OID values and the
                        // friendly names are compared to determine whether the curve is of the specified type.
                        var curve = parameters.Curve.Oid switch
                        {
                            { FriendlyName: "nistP256" } or { Value: "1.2.840.10045.3.1.7" } => JsonWebKeyECTypes.P256,
                            { FriendlyName: "nistP384" } or { Value: "1.3.132.0.34"        } => JsonWebKeyECTypes.P384,
                            { FriendlyName: "nistP521" } or { Value: "1.3.132.0.35"        } => JsonWebKeyECTypes.P521,

                            _ => null
                        };

                        if (string.IsNullOrEmpty(curve))
                        {
                            context.Logger.LogWarning(6167, SR.GetResourceString(SR.ID6167), credentials.Key.GetType().Name);

                            continue;
                        }

                        Debug.Assert(parameters.Q.X is not null && parameters.Q.Y is not null, SR.GetResourceString(SR.ID4004));

                        key.Kty = JsonWebAlgorithmsKeyTypes.EllipticCurve;
                        key.Crv = curve;

                        // Note: both X and Y must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7518#section-6.2.1.2.
                        key.X = Base64Url.EncodeToString(parameters.Q.X);
                        key.Y = Base64Url.EncodeToString(parameters.Q.Y);
                    }

                    else
                    {
                        if (!TryGetRSAParameters(credentials.Key, out RSAParameters parameters))
                        {
                            context.Logger.LogWarning(6073, SR.GetResourceString(SR.ID6073), credentials.Key.GetType().Name);

                            continue;
                        }

                        Debug.Assert(parameters.Exponent is not null && parameters.Modulus is not null, SR.GetResourceString(SR.ID4003));

                        key.Kty = JsonWebAlgorithmsKeyTypes.RSA;

                        // Note: both E and N must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7518#section-6.3.1.1.
                        key.E = Base64Url.EncodeToString(parameters.Exponent);
                        key.N = Base64Url.EncodeToString(parameters.Modulus);
                    }

                    // If the signing key is embedded in a X.509 certificate, set
                    // the x5t and x5c parameters using the certificate details.
                    if (credentials.Key is X509SecurityKey { Certificate: X509Certificate2 certificate })
                    {
                        // x5t must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7517#section-4.8.
                        key.X5t = Base64Url.EncodeToString(certificate.GetCertHash());

                        // x5t#S256 must be base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7517#section-4.9.
                        key.X5tS256 = Base64Url.EncodeToString(certificate.GetCertHash(HashAlgorithmName.SHA256));

                        // Unlike E or N, the certificates contained in x5c
                        // must be base64-encoded and not base64url-encoded.
                        // See https://tools.ietf.org/html/rfc7517#section-4.7.
                        key.X5c.Add(Convert.ToBase64String(certificate.RawData));
                    }

                    context.Keys.Add(key);
                }

                return ValueTask.CompletedTask;

                // Note: IdentityModel 5+ doesn't expose a method allowing to retrieve the underlying algorithm
                // from a generic security key. To work around this limitation, these local functions try to
                // cast the security key to the built-in IdentityModel types to extract the required instance.
                //
                // See https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/issues/395.

                static bool TryGetECParameters(SecurityKey key, out ECParameters parameters)
                {
                    switch (key)
                    {
                        case X509SecurityKey { PublicKey: ECDsa algorithm }:
                            parameters = algorithm.ExportParameters(includePrivateParameters: false);
                            return true;

                        case ECDsaSecurityKey { ECDsa: ECDsa algorithm }:
                            parameters = algorithm.ExportParameters(includePrivateParameters: false);
                            return true;

                        default:
                            parameters = default;
                            return false;
                    }
                }

                static bool TryGetRSAParameters(SecurityKey key, out RSAParameters parameters)
                {
                    switch (key)
                    {
                        case X509SecurityKey { PublicKey: RSA algorithm }:
                            parameters = algorithm.ExportParameters(includePrivateParameters: false);
                            return true;

                        case RsaSecurityKey { Rsa: RSA algorithm }:
                            parameters = algorithm.ExportParameters(includePrivateParameters: false);
                            return true;

                        // Note: the private parameters are deliberately not copied to prevent them from being exposed.
                        case RsaSecurityKey { Parameters: RSAParameters value }:
                            parameters = new RSAParameters { Exponent = value.Exponent, Modulus = value.Modulus };
                            return true;

                        default:
                            parameters = default;
                            return false;
                    }
                }
            }
        }
    }
}
