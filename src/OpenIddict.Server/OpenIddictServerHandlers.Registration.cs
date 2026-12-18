/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Buffers.Text;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictExceptions;

namespace OpenIddict.Server;

public static partial class OpenIddictServerHandlers
{
    public static class Registration
    {
        public static ImmutableArray<OpenIddictServerHandlerDescriptor> DefaultHandlers { get; } =
        [
            /*
             * Registration request top-level processing:
             */
            ExtractRegistrationRequest.Descriptor,
            ValidateRegistrationRequest.Descriptor,
            HandleRegistrationRequest.Descriptor,
            ApplyRegistrationResponse<ProcessErrorContext>.Descriptor,
            ApplyRegistrationResponse<ProcessRequestContext>.Descriptor,

            /*
             * Registration request validation:
             */
            ValidateRedirectUris.Descriptor,
            ValidateUriParameters.Descriptor,
            ValidateGrantTypes.Descriptor,
            ValidateResponseTypes.Descriptor,
            ValidateTokenEndpointAuthenticationMethod.Descriptor,
            ValidateJsonWebKeySet.Descriptor,
            ValidateScopes.Descriptor,
            ValidateApplicationType.Descriptor,
            ValidateClientNames.Descriptor,

            /*
             * Registration request handling:
             */
            AttachClientMetadata.Descriptor,
            AttachClientCredentials.Descriptor,
            CreateApplication.Descriptor,
            CreateRegistrationAccessToken.Descriptor,
            AttachClientInformation.Descriptor,

            /*
             * Registration management request top-level processing:
             */
            ExtractRegistrationManagementRequest.Descriptor,
            ValidateRegistrationManagementRequest.Descriptor,
            HandleRegistrationManagementRequest.Descriptor,
            ApplyRegistrationManagementResponse<ProcessErrorContext>.Descriptor,
            ApplyRegistrationManagementResponse<ProcessRequestContext>.Descriptor,

            /*
             * Registration management request validation:
             */
            ValidateOperation.Descriptor,
            ValidateRegistrationAccessTokenParameter.Descriptor,
            ValidateClientIdParameter.Descriptor,
            ValidateRegistrationAccessToken.Descriptor,
            ValidateClientSecretParameter.Descriptor,
            ValidateClientMetadata.Descriptor,

            /*
             * Registration management request handling:
             */
            AttachApplication.Descriptor,
            AttachApplicationDescriptor.Descriptor,
            UpdateClientMetadata.Descriptor,
            UpdateApplication.Descriptor,
            DeleteApplication.Descriptor,
            AttachManagedClientInformation.Descriptor
        ];

        /// <summary>
        /// Gets the names of the client metadata that are stored as application properties,
        /// as they don't have a first-class equivalent in the application entities.
        /// </summary>
        private static ImmutableArray<string> StoredClientMetadata { get; } =
        [
            Parameters.ClientUri,
            Parameters.Contacts,
            Parameters.LogoUri,
            Parameters.PolicyUri,
            Parameters.SoftwareId,
            Parameters.SoftwareVersion,
            Parameters.TokenEndpointAuthMethod,
            Parameters.TosUri
        ];

        /// <summary>
        /// Contains the logic responsible for extracting registration requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ExtractRegistrationRequest : IOpenIddictServerHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ExtractRegistrationRequest(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireRegistrationRequest>()
                    .UseSingletonHandler<ExtractRegistrationRequest>()
                    .SetOrder(100_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ExtractRegistrationRequestContext(context.Transaction);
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
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0543));
                }

                context.Logger.LogInformation(6322, SR.GetResourceString(SR.ID6322), notification.Request);
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating registration requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ValidateRegistrationRequest : IOpenIddictServerHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ValidateRegistrationRequest(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireRegistrationRequest>()
                    .UseSingletonHandler<ValidateRegistrationRequest>()
                    .SetOrder(ExtractRegistrationRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ValidateRegistrationRequestContext(context.Transaction);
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

                context.Logger.LogInformation(6323, SR.GetResourceString(SR.ID6323));
            }
        }

        /// <summary>
        /// Contains the logic responsible for handling registration requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class HandleRegistrationRequest : IOpenIddictServerHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public HandleRegistrationRequest(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireRegistrationRequest>()
                    .UseSingletonHandler<HandleRegistrationRequest>()
                    .SetOrder(ValidateRegistrationRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new HandleRegistrationRequestContext(context.Transaction);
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

                var response = new OpenIddictResponse();

                foreach (var metadata in notification.Metadata)
                {
                    response.SetParameter(metadata.Key, metadata.Value);
                }

                context.Transaction.Response = response;
            }
        }

        /// <summary>
        /// Contains the logic responsible for processing registration responses and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ApplyRegistrationResponse<TContext> : IOpenIddictServerHandler<TContext> where TContext : BaseRequestContext
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ApplyRegistrationResponse(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<TContext>()
                    .AddFilter<RequireRegistrationRequest>()
                    .UseSingletonHandler<ApplyRegistrationResponse<TContext>>()
                    .SetOrder(500_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(TContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ApplyRegistrationResponseContext(context.Transaction);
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

                throw new InvalidOperationException(SR.GetResourceString(SR.ID0544));
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify invalid redirect URIs.
        /// </summary>
        public sealed class ValidateRedirectUris : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateRedirectUris>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var uris = GetValues(context.Request, Parameters.RedirectUris);

                // Note: redirect URIs are required for clients using redirect-based flows.
                // See https://datatracker.ietf.org/doc/html/rfc7591#section-2 for more information.
                if (uris.IsEmpty && GetGrantTypes(context.Request) is var types &&
                   (types.Contains(GrantTypes.AuthorizationCode, StringComparer.Ordinal) || types.Contains(GrantTypes.Implicit, StringComparer.Ordinal)))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.RedirectUris);

                    context.Reject(
                        error: Errors.InvalidRedirectUri,
                        description: SR.FormatID2029(Parameters.RedirectUris),
                        uri: SR.FormatID8000(SR.ID2029));

                    return ValueTask.CompletedTask;
                }

                if (!uris.All(IsValidCallbackUri))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.RedirectUris);

                    context.Reject(
                        error: Errors.InvalidRedirectUri,
                        description: SR.FormatID2052(Parameters.RedirectUris),
                        uri: SR.FormatID8000(SR.ID2052));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify invalid URI parameters.
        /// </summary>
        public sealed class ValidateUriParameters : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateUriParameters>()
                    .SetOrder(ValidateRedirectUris.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (!GetValues(context.Request, Parameters.PostLogoutRedirectUris).All(IsValidCallbackUri))
                {
                    Reject(Parameters.PostLogoutRedirectUris);

                    return ValueTask.CompletedTask;
                }

                foreach (var name in (ReadOnlySpan<string>) [Parameters.BackchannelLogoutUri, Parameters.ClientUri,
                                                             Parameters.LogoUri, Parameters.PolicyUri, Parameters.TosUri])
                {
                    var value = context.Request[name];
                    if (value is null)
                    {
                        continue;
                    }

                    if (!Uri.TryCreate((string?) value, UriKind.Absolute, out Uri? uri) ||
                        OpenIddictHelpers.IsImplicitFileUri(uri) || !string.IsNullOrEmpty(uri.Fragment))
                    {
                        Reject(name);

                        return ValueTask.CompletedTask;
                    }
                }

                return ValueTask.CompletedTask;

                void Reject(string parameter)
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), parameter);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2052(parameter),
                        uri: SR.FormatID8000(SR.ID2052));
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify unsupported grant types.
        /// </summary>
        public sealed class ValidateGrantTypes : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateGrantTypes>()
                    .SetOrder(ValidateUriParameters.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (!GetGrantTypes(context.Request).All(context.Options.GrantTypes.Contains))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.GrantTypes);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2032(Parameters.GrantTypes),
                        uri: SR.FormatID8000(SR.ID2032));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify
        /// unsupported response types or response types that don't match the grant types.
        /// </summary>
        public sealed class ValidateResponseTypes : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateResponseTypes>()
                    .SetOrder(ValidateGrantTypes.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var grantTypes = GetGrantTypes(context.Request);
                var responseTypes = GetResponseTypes(context.Request, grantTypes);

                // Ensure all the response types are enabled in the server options.
                // Note: response types can be specified in any order and are compared as unordered sets.
                if (!responseTypes.All(type => context.Options.ResponseTypes.Any(value => SplitResponseType(value).SetEquals(type))))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.ResponseTypes);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2032(Parameters.ResponseTypes),
                        uri: SR.FormatID8000(SR.ID2032));

                    return ValueTask.CompletedTask;
                }

                // Ensure the grant types and response types are consistent, as required by the specification.
                // See https://datatracker.ietf.org/doc/html/rfc7591#section-2.1 for more information.
                var consistent = responseTypes.All(type =>
                    (!type.Contains(ResponseTypes.Code)                                         || grantTypes.Contains(GrantTypes.AuthorizationCode, StringComparer.Ordinal)) &&
                    (!type.Contains(ResponseTypes.IdToken) && !type.Contains(ResponseTypes.Token) || grantTypes.Contains(GrantTypes.Implicit, StringComparer.Ordinal)));

                // Ensure response types are specified when the authorization code or implicit grants are used.
                if (responseTypes.IsEmpty && (grantTypes.Contains(GrantTypes.AuthorizationCode, StringComparer.Ordinal) || grantTypes.Contains(GrantTypes.Implicit, StringComparer.Ordinal)))
                {
                    consistent = false;
                }

                if (!consistent)
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.ResponseTypes);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2219(Parameters.ResponseTypes, Parameters.GrantTypes),
                        uri: SR.FormatID8000(SR.ID2219));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify an unsupported token endpoint authentication method.
        /// </summary>
        public sealed class ValidateTokenEndpointAuthenticationMethod : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateTokenEndpointAuthenticationMethod>()
                    .SetOrder(ValidateResponseTypes.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: only the client authentication methods whose required data can be stored using
                // the existing application properties are supported for dynamically registered clients.
                var method = GetTokenEndpointAuthenticationMethod(context.Request);
                if (method is not (ClientAuthenticationMethods.None             or
                                   ClientAuthenticationMethods.ClientSecretBasic or
                                   ClientAuthenticationMethods.ClientSecretPost  or
                                   ClientAuthenticationMethods.PrivateKeyJwt) ||
                   (method is not ClientAuthenticationMethods.None && !context.Options.ClientAuthenticationMethods.Contains(method)))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.TokenEndpointAuthMethod);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2032(Parameters.TokenEndpointAuthMethod),
                        uri: SR.FormatID8000(SR.ID2032));

                    return ValueTask.CompletedTask;
                }

                // Public clients are not allowed to use the client credentials grant.
                if (method is ClientAuthenticationMethods.None && GetGrantTypes(context.Request).Contains(GrantTypes.ClientCredentials, StringComparer.Ordinal))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.TokenEndpointAuthMethod);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2219(Parameters.TokenEndpointAuthMethod, Parameters.GrantTypes),
                        uri: SR.FormatID8000(SR.ID2219));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify an invalid JSON Web Key Set.
        /// </summary>
        public sealed class ValidateJsonWebKeySet : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateJsonWebKeySet>()
                    .SetOrder(ValidateTokenEndpointAuthenticationMethod.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // The jwks and jwks_uri parameters MUST NOT be used together.
                // See https://datatracker.ietf.org/doc/html/rfc7591#section-2 for more information.
                if (context.Request[Parameters.Jwks] is not null && context.Request[Parameters.JwksUri] is not null)
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.JwksUri);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2218(Parameters.Jwks, Parameters.JwksUri),
                        uri: SR.FormatID8000(SR.ID2218));

                    return ValueTask.CompletedTask;
                }

                // Note: remote JSON Web Key Sets are not supported, as they cannot be stored in the application entity.
                if (context.Request[Parameters.JwksUri] is not null)
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.JwksUri);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2028(Parameters.JwksUri),
                        uri: SR.FormatID8000(SR.ID2028));

                    return ValueTask.CompletedTask;
                }

                if (context.Request[Parameters.Jwks] is not null)
                {
                    // Ensure the JSON Web Key Set is valid and doesn't contain any private or symmetric key material.
                    //
                    // Note: JsonWebKey.HasPrivateKey only returns true when all the private parameters are present
                    // (e.g for RSA keys, d, p, q, dp, dq and qi), so the individual parameters are also checked here.
                    var set = GetJsonWebKeySet(context.Request);
                    if (set is not { Keys.Count: > 0 } || set.Keys.Any(static key => key.HasPrivateKey ||
                        !string.IsNullOrEmpty(key.D)  || !string.IsNullOrEmpty(key.DP) || !string.IsNullOrEmpty(key.DQ) ||
                        !string.IsNullOrEmpty(key.P)  || !string.IsNullOrEmpty(key.Q)  || !string.IsNullOrEmpty(key.QI) ||
                        !string.IsNullOrEmpty(key.K)))
                    {
                        context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.Jwks);

                        context.Reject(
                            error: Errors.InvalidClientMetadata,
                            description: SR.FormatID2052(Parameters.Jwks),
                            uri: SR.FormatID8000(SR.ID2052));

                        return ValueTask.CompletedTask;
                    }
                }

                // Clients using private_key_jwt MUST register their public keys.
                else if (GetTokenEndpointAuthenticationMethod(context.Request) is ClientAuthenticationMethods.PrivateKeyJwt)
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.Jwks);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2037(Parameters.TokenEndpointAuthMethod, Parameters.Jwks),
                        uri: SR.FormatID8000(SR.ID2037));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify unregistered scopes.
        /// </summary>
        public sealed class ValidateScopes : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .AddFilter<RequireScopeValidationEnabled>()
                    .UseSingletonHandler<ValidateScopes>()
                    .SetOrder(ValidateJsonWebKeySet.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // If all the specified scopes are registered in the options, avoid making a database lookup.
                var scopes = context.Request.GetScopes().ToHashSet(StringComparer.Ordinal);
                scopes.ExceptWith(context.Options.Scopes);

                // Note: the remaining scopes are only checked if the degraded mode was not enabled,
                // as this requires using the scope manager, which is never used with the degraded mode,
                // even if the service was registered and resolved from the dependency injection container.
                if (scopes.Count is not 0 && !context.Options.EnableDegradedMode)
                {
                    var manager = context.ServiceProvider.GetService<IOpenIddictScopeManager>()
                        ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                    await foreach (var scope in manager.FindByNamesAsync([.. scopes], context.CancellationToken))
                    {
                        var name = await manager.GetNameAsync(scope, context.CancellationToken);
                        if (!string.IsNullOrEmpty(name))
                        {
                            scopes.Remove(name);
                        }
                    }
                }

                // If at least one scope was not recognized, return an error.
                if (scopes.Count is not 0)
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.Scope);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2052(Parameters.Scope),
                        uri: SR.FormatID8000(SR.ID2052));

                    return;
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify an unsupported application type.
        /// </summary>
        public sealed class ValidateApplicationType : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateApplicationType>()
                    .SetOrder(ValidateScopes.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Request[Parameters.ApplicationType] is not null &&
                    (string?) context.Request[Parameters.ApplicationType] is not (ApplicationTypes.Native or ApplicationTypes.Web))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.ApplicationType);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2032(Parameters.ApplicationType),
                        uri: SR.FormatID8000(SR.ID2032));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration requests that specify invalid localized client names.
        /// </summary>
        public sealed class ValidateClientNames : IOpenIddictServerHandler<ValidateRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationRequestContext>()
                    .UseSingletonHandler<ValidateClientNames>()
                    .SetOrder(ValidateApplicationType.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                foreach (var (name, _) in GetLocalizedClientNames(context.Request))
                {
                    // Note: localized client names are represented using the "client_name#[language tag]" syntax.
                    // See https://datatracker.ietf.org/doc/html/rfc7591#section-2.2 for more information.
                    if (GetCulture(name[(Parameters.ClientName.Length + 1)..]) is null)
                    {
                        context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), name);

                        context.Reject(
                            error: Errors.InvalidClientMetadata,
                            description: SR.FormatID2052(name),
                            uri: SR.FormatID8000(SR.ID2052));

                        return ValueTask.CompletedTask;
                    }
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for populating the application descriptor using the client metadata.
        /// </summary>
        public sealed class AttachClientMetadata : IOpenIddictServerHandler<HandleRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationRequestContext>()
                    .UseSingletonHandler<AttachClientMetadata>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                ApplyClientMetadata(context.Descriptor, context.Request, context.Options);

                // Store the date at which the client identifier was issued so it can be returned by the management endpoint.
                context.Descriptor.Properties[Parameters.ClientIdIssuedAt] = JsonSerializer.SerializeToElement(
                    context.Options.TimeProvider.GetUtcNow().ToUnixTimeSeconds(), OpenIddictSerializer.Default.Int64);

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for generating the client identifier and client secret of the client application.
        /// </summary>
        public sealed class AttachClientCredentials : IOpenIddictServerHandler<HandleRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationRequestContext>()
                    .UseSingletonHandler<AttachClientCredentials>()
                    .SetOrder(AttachClientMetadata.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the client identifier is always generated by the authorization server.
                context.Descriptor.ClientId ??= Guid.NewGuid().ToString();

                // Generate a client secret if the client application uses a secret-based authentication method.
                if (string.IsNullOrEmpty(context.Descriptor.ClientSecret) &&
                    GetTokenEndpointAuthenticationMethod(context.Request) is ClientAuthenticationMethods.ClientSecretBasic or
                                                                             ClientAuthenticationMethods.ClientSecretPost)
                {
                    context.ClientSecret ??= CreateSecret();
                    context.Descriptor.ClientSecret = context.ClientSecret;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for creating the client application.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class CreateApplication : IOpenIddictServerHandler<HandleRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .UseSingletonHandler<CreateApplication>()
                    .SetOrder(AttachClientCredentials.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(HandleRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // If the application was already created by a custom handler, don't create it again.
                if (context.Application is not null)
                {
                    return;
                }

                var manager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                try
                {
                    context.Application = await manager.CreateAsync(context.Descriptor, context.CancellationToken);
                }

                catch (ValidationException exception)
                {
                    context.Logger.LogInformation(6326, exception, SR.GetResourceString(SR.ID6326), Parameters.ClientId);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: exception.Results.FirstOrDefault(static result => result != System.ComponentModel.DataAnnotations.ValidationResult.Success)?.ErrorMessage,
                        uri: null);

                    return;
                }

                context.Logger.LogInformation(6328, SR.GetResourceString(SR.ID6328), context.Descriptor.ClientId);
            }
        }

        /// <summary>
        /// Contains the logic responsible for creating the registration access token
        /// that can be used by the client application to manage its registration.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class CreateRegistrationAccessToken : IOpenIddictServerHandler<HandleRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .AddFilter<RequireTokenStorageEnabled>()
                    .UseSingletonHandler<CreateRegistrationAccessToken>()
                    .SetOrder(CreateApplication.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(HandleRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: registration access tokens are only useful when the management endpoint is enabled.
                if (context.Options.RegistrationManagementEndpointUris.Count is 0 ||
                    context.Application is null || !string.IsNullOrEmpty(context.RegistrationAccessToken))
                {
                    return;
                }

                var applicationManager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                var tokenManager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                var token = CreateSecret();

                // Note: the registration access token is stored as a reference token entry
                // whose identifier is automatically hashed by the token manager before being
                // stored, so that the actual value can't be recovered from the database.
                await tokenManager.CreateAsync(new OpenIddictTokenDescriptor
                {
                    ApplicationId = await applicationManager.GetIdAsync(context.Application, context.CancellationToken),
                    CreationDate = context.Options.TimeProvider.GetUtcNow(),
                    ReferenceId = token,
                    Status = Statuses.Valid,
                    Type = TokenTypeIdentifiers.Private.RegistrationAccessToken
                }, context.CancellationToken);

                context.RegistrationAccessToken = token;
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the client information to the registration response.
        /// </summary>
        public sealed class AttachClientInformation : IOpenIddictServerHandler<HandleRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationRequestContext>()
                    .UseSingletonHandler<AttachClientInformation>()
                    .SetOrder(CreateRegistrationAccessToken.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                PopulateClientInformation(context, context.Metadata, context.Descriptor,
                    context.ClientSecret, context.RegistrationAccessToken);

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting registration management requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ExtractRegistrationManagementRequest : IOpenIddictServerHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ExtractRegistrationManagementRequest(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireRegistrationManagementRequest>()
                    .UseSingletonHandler<ExtractRegistrationManagementRequest>()
                    .SetOrder(100_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ExtractRegistrationManagementRequestContext(context.Transaction);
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
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0545));
                }

                context.Logger.LogInformation(6324, SR.GetResourceString(SR.ID6324), notification.Request);
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating registration management requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ValidateRegistrationManagementRequest : IOpenIddictServerHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ValidateRegistrationManagementRequest(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireRegistrationManagementRequest>()
                    .UseSingletonHandler<ValidateRegistrationManagementRequest>()
                    .SetOrder(ExtractRegistrationManagementRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ValidateRegistrationManagementRequestContext(context.Transaction);
                await _dispatcher.DispatchAsync(notification);

                // Store the context object in the transaction so it can be later retrieved by handlers
                // that want to access the resolved application without triggering a new validation process.
                context.Transaction.SetProperty(typeof(ValidateRegistrationManagementRequestContext).FullName!, notification);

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

                context.Logger.LogInformation(6325, SR.GetResourceString(SR.ID6325));
            }
        }

        /// <summary>
        /// Contains the logic responsible for handling registration management requests and invoking the corresponding event handlers.
        /// </summary>
        public sealed class HandleRegistrationManagementRequest : IOpenIddictServerHandler<ProcessRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public HandleRegistrationManagementRequest(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
                    .AddFilter<RequireRegistrationManagementRequest>()
                    .UseSingletonHandler<HandleRegistrationManagementRequest>()
                    .SetOrder(ValidateRegistrationManagementRequest.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ProcessRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new HandleRegistrationManagementRequestContext(context.Transaction);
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

                // Note: delete operations result in an empty response being returned to the client.
                var response = new OpenIddictResponse();

                foreach (var metadata in notification.Metadata)
                {
                    response.SetParameter(metadata.Key, metadata.Value);
                }

                context.Transaction.Response = response;
            }
        }

        /// <summary>
        /// Contains the logic responsible for processing registration management responses and invoking the corresponding event handlers.
        /// </summary>
        public sealed class ApplyRegistrationManagementResponse<TContext> : IOpenIddictServerHandler<TContext> where TContext : BaseRequestContext
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ApplyRegistrationManagementResponse(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<TContext>()
                    .AddFilter<RequireRegistrationManagementRequest>()
                    .UseSingletonHandler<ApplyRegistrationManagementResponse<TContext>>()
                    .SetOrder(500_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(TContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ApplyRegistrationManagementResponseContext(context.Transaction);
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

                throw new InvalidOperationException(SR.GetResourceString(SR.ID0546));
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration management requests that don't specify a supported operation.
        /// </summary>
        public sealed class ValidateOperation : IOpenIddictServerHandler<ValidateRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationManagementRequestContext>()
                    .UseSingletonHandler<ValidateOperation>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Operation is not (OpenIddictServerRegistrationManagementOperation.Read   or
                                              OpenIddictServerRegistrationManagementOperation.Update or
                                              OpenIddictServerRegistrationManagementOperation.Delete))
                {
                    context.Reject(
                        error: Errors.InvalidRequest,
                        description: SR.GetResourceString(SR.ID2084),
                        uri: SR.FormatID8000(SR.ID2084));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration management requests that don't specify a registration access token.
        /// </summary>
        public sealed class ValidateRegistrationAccessTokenParameter : IOpenIddictServerHandler<ValidateRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationManagementRequestContext>()
                    .UseSingletonHandler<ValidateRegistrationAccessTokenParameter>()
                    .SetOrder(ValidateOperation.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: the registration access token is sent using the standard bearer authentication scheme.
                // See https://datatracker.ietf.org/doc/html/rfc7592#section-2 for more information.
                if (string.IsNullOrEmpty(context.Request.AccessToken))
                {
                    context.Reject(
                        error: Errors.MissingToken,
                        description: SR.GetResourceString(SR.ID2000),
                        uri: SR.FormatID8000(SR.ID2000));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration management requests that don't specify a client identifier.
        /// </summary>
        public sealed class ValidateClientIdParameter : IOpenIddictServerHandler<ValidateRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationManagementRequestContext>()
                    .UseSingletonHandler<ValidateClientIdParameter>()
                    .SetOrder(ValidateRegistrationAccessTokenParameter.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (string.IsNullOrEmpty(context.Request.ClientId))
                {
                    context.Logger.LogInformation(6331, SR.GetResourceString(SR.ID6331), Parameters.ClientId);

                    context.Reject(
                        error: Errors.InvalidRequest,
                        description: SR.FormatID2029(Parameters.ClientId),
                        uri: SR.FormatID8000(SR.ID2029));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration management requests that specify an invalid registration access token.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class ValidateRegistrationAccessToken : IOpenIddictServerHandler<ValidateRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationManagementRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .UseSingletonHandler<ValidateRegistrationAccessToken>()
                    .SetOrder(ValidateClientIdParameter.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ValidateRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(!string.IsNullOrEmpty(context.Request.AccessToken), SR.FormatID4000(Parameters.AccessToken));
                Debug.Assert(!string.IsNullOrEmpty(context.Request.ClientId), SR.FormatID4000(Parameters.ClientId));

                var applicationManager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                var tokenManager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                // Note: the same error is deliberately returned for all the failure cases (unknown or revoked token,
                // unknown client or token that doesn't belong to the specified client) to avoid leaking information.
                // See https://datatracker.ietf.org/doc/html/rfc7592#section-2 for more information.
                var token = await tokenManager.FindByReferenceIdAsync(context.Request.AccessToken, context.CancellationToken);
                if (token is null ||
                    !await tokenManager.HasTypeAsync(token, TokenTypeIdentifiers.Private.RegistrationAccessToken, context.CancellationToken) ||
                    !await tokenManager.HasStatusAsync(token, Statuses.Valid, context.CancellationToken) ||
                    await tokenManager.GetExpirationDateAsync(token, context.CancellationToken) is DateTimeOffset date &&
                    date < context.Options.TimeProvider.GetUtcNow())
                {
                    Reject();

                    return;
                }

                var identifier = await tokenManager.GetApplicationIdAsync(token, context.CancellationToken);
                if (string.IsNullOrEmpty(identifier))
                {
                    Reject();

                    return;
                }

                var application = await applicationManager.FindByIdAsync(identifier, context.CancellationToken);
                if (application is null || !string.Equals(context.Request.ClientId,
                    await applicationManager.GetClientIdAsync(application, context.CancellationToken), StringComparison.Ordinal))
                {
                    Reject();

                    return;
                }

                context.Application = application;

                void Reject()
                {
                    context.Logger.LogInformation(6327, SR.GetResourceString(SR.ID6327));

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2004),
                        uri: SR.FormatID8000(SR.ID2004));
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting registration management update
        /// requests that specify a client secret that doesn't match the current secret.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class ValidateClientSecretParameter : IOpenIddictServerHandler<ValidateRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationManagementRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .AddFilter<RequireRegistrationManagementUpdateRequest>()
                    .UseSingletonHandler<ValidateClientSecretParameter>()
                    .SetOrder(ValidateRegistrationAccessToken.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ValidateRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Application is not null, SR.GetResourceString(SR.ID4023));

                // Note: when specified, the client secret MUST match the current client secret.
                // See https://datatracker.ietf.org/doc/html/rfc7592#section-2.2 for more information.
                if (string.IsNullOrEmpty(context.Request.ClientSecret))
                {
                    return;
                }

                var manager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                if (!await manager.HasClientTypeAsync(context.Application, ClientTypes.Confidential, context.CancellationToken) ||
                    !await manager.ValidateClientSecretAsync(context.Application, context.Request.ClientSecret, context.CancellationToken))
                {
                    context.Logger.LogInformation(6326, SR.GetResourceString(SR.ID6326), Parameters.ClientSecret);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: SR.FormatID2052(Parameters.ClientSecret),
                        uri: SR.FormatID8000(SR.ID2052));

                    return;
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating the client metadata sent as part of registration management update requests.
        /// Note: the client metadata is validated using the same handlers as the ones used to validate registration requests.
        /// </summary>
        public sealed class ValidateClientMetadata : IOpenIddictServerHandler<ValidateRegistrationManagementRequestContext>
        {
            private readonly IOpenIddictServerDispatcher _dispatcher;

            public ValidateClientMetadata(IOpenIddictServerDispatcher dispatcher)
                => _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRegistrationManagementRequestContext>()
                    .AddFilter<RequireRegistrationManagementUpdateRequest>()
                    .UseSingletonHandler<ValidateClientMetadata>()
                    .SetOrder(ValidateClientSecretParameter.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ValidateRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = new ValidateRegistrationRequestContext(context.Transaction);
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
                        error: notification.Error ?? Errors.InvalidClientMetadata,
                        description: notification.ErrorDescription,
                        uri: notification.ErrorUri);
                    return;
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the client application resolved during the validation phase.
        /// </summary>
        public sealed class AttachApplication : IOpenIddictServerHandler<HandleRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationManagementRequestContext>()
                    .UseSingletonHandler<AttachApplication>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var notification = context.Transaction.GetProperty<ValidateRegistrationManagementRequestContext>(
                    typeof(ValidateRegistrationManagementRequestContext).FullName!)
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0007));

                context.Application ??= notification.Application;

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for populating the application descriptor using the existing client application.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class AttachApplicationDescriptor : IOpenIddictServerHandler<HandleRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationManagementRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .UseSingletonHandler<AttachApplicationDescriptor>()
                    .SetOrder(AttachApplication.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(HandleRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Application is null || context.Operation is OpenIddictServerRegistrationManagementOperation.Delete)
                {
                    return;
                }

                var manager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                await manager.PopulateAsync(context.Descriptor, context.Application, context.CancellationToken);
            }
        }

        /// <summary>
        /// Contains the logic responsible for replacing the client metadata of the application descriptor.
        /// </summary>
        public sealed class UpdateClientMetadata : IOpenIddictServerHandler<HandleRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationManagementRequestContext>()
                    .AddFilter<RequireRegistrationManagementUpdateRequest>()
                    .UseSingletonHandler<UpdateClientMetadata>()
                    .SetOrder(AttachApplicationDescriptor.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: update requests replace all the client metadata: omitted values are treated as empty values.
                // See https://datatracker.ietf.org/doc/html/rfc7592#section-2.2 for more information.
                RemoveClientMetadata(context.Descriptor);
                ApplyClientMetadata(context.Descriptor, context.Request, context.Options);

                if (GetTokenEndpointAuthenticationMethod(context.Request) is ClientAuthenticationMethods.ClientSecretBasic or
                                                                             ClientAuthenticationMethods.ClientSecretPost)
                {
                    // If the client application didn't have a client secret yet, generate a new one.
                    if (string.IsNullOrEmpty(context.Descriptor.ClientSecret))
                    {
                        context.ClientSecret ??= CreateSecret();
                        context.Descriptor.ClientSecret = context.ClientSecret;
                    }

                    // Otherwise, keep the existing secret and return the value
                    // sent by the client application (if it was specified).
                    else
                    {
                        context.ClientSecret ??= context.Request.ClientSecret;
                    }
                }

                else
                {
                    context.Descriptor.ClientSecret = null;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for updating the client application.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class UpdateApplication : IOpenIddictServerHandler<HandleRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationManagementRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .AddFilter<RequireRegistrationManagementUpdateRequest>()
                    .UseSingletonHandler<UpdateApplication>()
                    .SetOrder(UpdateClientMetadata.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(HandleRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Application is not null, SR.GetResourceString(SR.ID4023));

                var manager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                try
                {
                    await manager.UpdateAsync(context.Application, context.Descriptor, context.CancellationToken);
                }

                catch (ValidationException exception)
                {
                    context.Logger.LogInformation(6326, exception, SR.GetResourceString(SR.ID6326), Parameters.ClientId);

                    context.Reject(
                        error: Errors.InvalidClientMetadata,
                        description: exception.Results.FirstOrDefault(static result => result != System.ComponentModel.DataAnnotations.ValidationResult.Success)?.ErrorMessage,
                        uri: null);

                    return;
                }

                context.Logger.LogInformation(6329, SR.GetResourceString(SR.ID6329), context.Descriptor.ClientId);
            }
        }

        /// <summary>
        /// Contains the logic responsible for deleting the client application.
        /// Note: this handler is not used when the degraded mode is enabled.
        /// </summary>
        public sealed class DeleteApplication : IOpenIddictServerHandler<HandleRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationManagementRequestContext>()
                    .AddFilter<RequireDegradedModeDisabled>()
                    .AddFilter<RequireRegistrationManagementDeleteRequest>()
                    .UseSingletonHandler<DeleteApplication>()
                    .SetOrder(UpdateApplication.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(HandleRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Application is not null, SR.GetResourceString(SR.ID4023));

                var manager = context.ServiceProvider.GetService<IOpenIddictApplicationManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0016));

                var identifier = await manager.GetClientIdAsync(context.Application, context.CancellationToken);

                // Note: deleting the application also deletes the tokens (including the
                // registration access token) and authorizations associated with it.
                await manager.DeleteAsync(context.Application, context.CancellationToken);

                context.Logger.LogInformation(6330, SR.GetResourceString(SR.ID6330), identifier);
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the client information to the registration management response.
        /// </summary>
        public sealed class AttachManagedClientInformation : IOpenIddictServerHandler<HandleRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRegistrationManagementRequestContext>()
                    .UseSingletonHandler<AttachManagedClientInformation>()
                    .SetOrder(DeleteApplication.Descriptor.Order + 1_000)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(HandleRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: delete operations always result in an empty response.
                if (context.Operation is OpenIddictServerRegistrationManagementOperation.Delete)
                {
                    return ValueTask.CompletedTask;
                }

                // Note: the registration access token is not rotated and is returned as-is.
                PopulateClientInformation(context, context.Metadata, context.Descriptor,
                    context.ClientSecret, context.RegistrationAccessToken ?? context.Request.AccessToken);

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Creates a new high-entropy secret that can be used as a client secret or as a registration access token.
        /// </summary>
        private static string CreateSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(count: 256 / 8));

        /// <summary>
        /// Resolves the non-empty values of the specified parameter.
        /// </summary>
        private static ImmutableArray<string> GetValues(OpenIddictRequest request, string name)
            => request[name] is OpenIddictParameter parameter && (ImmutableArray<string?>?) parameter is ImmutableArray<string?> values
                ? [.. values.Where(static value => !string.IsNullOrEmpty(value)).Cast<string>()]
                : [];

        /// <summary>
        /// Resolves the grant types specified by the client, or the default value if none was specified.
        /// </summary>
        private static ImmutableArray<string> GetGrantTypes(OpenIddictRequest request)
            // Note: when omitted, the default grant type is "authorization_code".
            // See https://datatracker.ietf.org/doc/html/rfc7591#section-2 for more information.
            => request[Parameters.GrantTypes] is null ? [GrantTypes.AuthorizationCode] : GetValues(request, Parameters.GrantTypes);

        /// <summary>
        /// Resolves the response types specified by the client, or the default value if none was specified.
        /// </summary>
        private static ImmutableArray<HashSet<string>> GetResponseTypes(OpenIddictRequest request, ImmutableArray<string> grantTypes)
        {
            // Note: when omitted, the default response type is "code". To allow registering clients that
            // don't use the authorization code flow (e.g clients only using the client credentials grant)
            // without having to explicitly specify an empty array, the default value is only used when the
            // authorization code grant is used. See https://datatracker.ietf.org/doc/html/rfc7591#section-2.
            if (request[Parameters.ResponseTypes] is null)
            {
                return grantTypes.Contains(GrantTypes.AuthorizationCode, StringComparer.Ordinal) ? [[ResponseTypes.Code]] : [];
            }

            return [.. GetValues(request, Parameters.ResponseTypes).Select(SplitResponseType)];
        }

        /// <summary>
        /// Splits the specified response type into its individual components.
        /// </summary>
        private static HashSet<string> SplitResponseType(string type)
            => type.Split(Separators.Space, StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);

        /// <summary>
        /// Resolves the token endpoint authentication method specified by the client, or the default value if none was specified.
        /// </summary>
        private static string GetTokenEndpointAuthenticationMethod(OpenIddictRequest request)
            // Note: when omitted, the default authentication method is "client_secret_basic".
            // See https://datatracker.ietf.org/doc/html/rfc7591#section-2 for more information.
            => (string?) request[Parameters.TokenEndpointAuthMethod] is { Length: > 0 } method ? method : ClientAuthenticationMethods.ClientSecretBasic;

        /// <summary>
        /// Resolves the JSON Web Key Set specified by the client, if applicable.
        /// </summary>
        private static JsonWebKeySet? GetJsonWebKeySet(OpenIddictRequest request)
        {
            var element = (JsonElement) request[Parameters.Jwks];
            if (element.ValueKind is not JsonValueKind.Object)
            {
                return null;
            }

            try
            {
                return JsonWebKeySet.Create(element.GetRawText());
            }

            catch (Exception exception) when (!OpenIddictHelpers.IsFatal(exception))
            {
                return null;
            }
        }

        /// <summary>
        /// Resolves the localized client names specified by the client.
        /// </summary>
        private static IEnumerable<(string Name, string Value)> GetLocalizedClientNames(OpenIddictRequest request)
        {
            foreach (var parameter in request.GetParameters())
            {
                if (parameter.Key.StartsWith(Parameters.ClientName + "#", StringComparison.Ordinal) &&
                    (string?) parameter.Value is { Length: > 0 } value)
                {
                    yield return (parameter.Key, value);
                }
            }
        }

        /// <summary>
        /// Resolves the culture corresponding to the specified language tag.
        /// </summary>
        private static CultureInfo? GetCulture(string tag)
        {
            if (string.IsNullOrEmpty(tag))
            {
                return null;
            }

            try
            {
                return CultureInfo.GetCultureInfo(tag);
            }

            catch (CultureNotFoundException)
            {
                return null;
            }
        }

        /// <summary>
        /// Determines whether the specified URI is a valid redirect or post-logout redirect URI.
        /// </summary>
        private static bool IsValidCallbackUri(string value)
        {
            if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) ||
                OpenIddictHelpers.IsImplicitFileUri(uri) || !string.IsNullOrEmpty(uri.Fragment))
            {
                return false;
            }

            // To prevent issuer fixation attacks where a malicious client would specify an "iss" parameter
            // in the callback URI, ensure the query - if present - doesn't include an "iss" parameter.
            return string.IsNullOrEmpty(uri.Query) || !OpenIddictHelpers.ParseQuery(uri.Query).ContainsKey(Parameters.Iss);
        }

        /// <summary>
        /// Removes the client metadata that can be updated by the client application from the specified descriptor.
        /// </summary>
        private static void RemoveClientMetadata(OpenIddictApplicationDescriptor descriptor)
        {
            descriptor.ApplicationType = null;
            descriptor.BackchannelLogoutUri = null;
            descriptor.ClientType = null;
            descriptor.DisplayName = null;
            descriptor.DisplayNames.Clear();
            descriptor.JsonWebKeySet = null;
            descriptor.PostLogoutRedirectUris.Clear();
            descriptor.RedirectUris.Clear();
            descriptor.Requirements.Remove(Requirements.Features.ProofKeyForCodeExchange);

            descriptor.Permissions.RemoveWhere(static permission =>
                permission is Permissions.Endpoints.Authorization       or Permissions.Endpoints.DeviceAuthorization or
                              Permissions.Endpoints.EndSession          or Permissions.Endpoints.PushedAuthorization or
                              Permissions.Endpoints.Revocation          or Permissions.Endpoints.Token               ||
                permission.StartsWith(Permissions.Prefixes.GrantType,    StringComparison.Ordinal) ||
                permission.StartsWith(Permissions.Prefixes.ResponseType, StringComparison.Ordinal) ||
                permission.StartsWith(Permissions.Prefixes.Scope,        StringComparison.Ordinal));

            foreach (var name in StoredClientMetadata)
            {
                descriptor.Properties.Remove(name);
            }
        }

        /// <summary>
        /// Populates the specified application descriptor using the client metadata sent by the client application.
        /// </summary>
        private static void ApplyClientMetadata(OpenIddictApplicationDescriptor descriptor,
            OpenIddictRequest request, OpenIddictServerOptions options)
        {
            var method = GetTokenEndpointAuthenticationMethod(request);

            descriptor.ApplicationType = (string?) request[Parameters.ApplicationType] ?? ApplicationTypes.Web;
            descriptor.ClientType = method is ClientAuthenticationMethods.None ? ClientTypes.Public : ClientTypes.Confidential;
            descriptor.DisplayName = (string?) request[Parameters.ClientName];
            descriptor.JsonWebKeySet = GetJsonWebKeySet(request);

            foreach (var (name, value) in GetLocalizedClientNames(request))
            {
                if (GetCulture(name[(Parameters.ClientName.Length + 1)..]) is CultureInfo culture)
                {
                    descriptor.DisplayNames[culture] = value;
                }
            }

            foreach (var uri in GetValues(request, Parameters.RedirectUris))
            {
                descriptor.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }

            foreach (var uri in GetValues(request, Parameters.PostLogoutRedirectUris))
            {
                descriptor.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
            }

            if ((string?) request[Parameters.BackchannelLogoutUri] is { Length: > 0 } address)
            {
                descriptor.BackchannelLogoutUri = new Uri(address, UriKind.Absolute);
            }

            var grantTypes = GetGrantTypes(request);
            var responseTypes = GetResponseTypes(request, grantTypes);

            foreach (var type in grantTypes)
            {
                descriptor.Permissions.Add(Permissions.Prefixes.GrantType + type);
            }

            foreach (var type in responseTypes)
            {
                // Note: OpenIddict uses the order defined in the server options for the response type permissions.
                descriptor.Permissions.Add(Permissions.Prefixes.ResponseType + (options.ResponseTypes.FirstOrDefault(
                    value => SplitResponseType(value).SetEquals(type)) ?? string.Join(' ', type)));
            }

            foreach (var scope in request.GetScopes())
            {
                descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
            }

            // Grant the endpoint permissions required by the grant types and response types used by the client.
            if (!responseTypes.IsEmpty)
            {
                descriptor.Permissions.Add(Permissions.Endpoints.Authorization);

                if (options.EndSessionEndpointUris.Count is not 0)
                {
                    descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
                }

                if (options.PushedAuthorizationEndpointUris.Count is not 0)
                {
                    descriptor.Permissions.Add(Permissions.Endpoints.PushedAuthorization);
                }
            }

            if (grantTypes.Any(static type => type is not GrantTypes.Implicit))
            {
                descriptor.Permissions.Add(Permissions.Endpoints.Token);

                if (options.RevocationEndpointUris.Count is not 0)
                {
                    descriptor.Permissions.Add(Permissions.Endpoints.Revocation);
                }
            }

            if (grantTypes.Contains(GrantTypes.DeviceCode, StringComparer.Ordinal))
            {
                descriptor.Permissions.Add(Permissions.Endpoints.DeviceAuthorization);
            }

            // Public clients using the authorization code flow are always required to use PKCE.
            if (descriptor.ClientType is ClientTypes.Public && grantTypes.Contains(GrantTypes.AuthorizationCode, StringComparer.Ordinal))
            {
                descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
            }

            // Store the client metadata that don't have a first-class equivalent as application properties.
            foreach (var name in StoredClientMetadata)
            {
                if (request[name] is OpenIddictParameter parameter && (JsonElement) parameter is
                    { ValueKind: not (JsonValueKind.Undefined or JsonValueKind.Null) } element)
                {
                    descriptor.Properties[name] = element.Clone();
                }
            }

            descriptor.Properties[Parameters.TokenEndpointAuthMethod] = JsonSerializer.SerializeToElement(
                method, OpenIddictSerializer.Default.String);
        }

        /// <summary>
        /// Populates the client information returned to the client application.
        /// </summary>
        private static void PopulateClientInformation(BaseContext context, Dictionary<string, OpenIddictParameter> metadata,
            OpenIddictApplicationDescriptor descriptor, string? secret, string? token)
        {
            // Note: values that were explicitly added by custom handlers are never overridden.
            void Add(string name, OpenIddictParameter? value)
            {
                if (value is not null && !metadata.ContainsKey(name))
                {
                    metadata[name] = value.Value;
                }
            }

            Add(Parameters.ClientId, descriptor.ClientId);

            if (!string.IsNullOrEmpty(secret))
            {
                Add(Parameters.ClientSecret, secret);

                // Note: client secrets generated by OpenIddict never expire.
                Add(Parameters.ClientSecretExpiresAt, 0);
            }

            if (descriptor.Properties.TryGetValue(Parameters.ClientIdIssuedAt, out JsonElement date) &&
                date.ValueKind is JsonValueKind.Number && date.TryGetInt64(out long value))
            {
                Add(Parameters.ClientIdIssuedAt, value);
            }

            if (!string.IsNullOrEmpty(token))
            {
                Add(Parameters.RegistrationAccessToken, token);

                if (OpenIddictHelpers.CreateAbsoluteUri(context.BaseUri,
                    context.Options.RegistrationManagementEndpointUris.FirstOrDefault()) is Uri uri)
                {
                    Add(Parameters.RegistrationClientUri, OpenIddictHelpers.AddQueryStringParameter(
                        uri, Parameters.ClientId, descriptor.ClientId).AbsoluteUri);
                }
            }

            Add(Parameters.ClientName, descriptor.DisplayName);

            foreach (var name in descriptor.DisplayNames)
            {
                Add(Parameters.ClientName + "#" + name.Key.Name, name.Value);
            }

            Add(Parameters.ApplicationType, descriptor.ApplicationType);

            if (descriptor.RedirectUris.Count is not 0)
            {
                Add(Parameters.RedirectUris, ImmutableArray.CreateRange<string?>(
                    descriptor.RedirectUris.Select(static uri => uri.OriginalString)));
            }

            if (descriptor.PostLogoutRedirectUris.Count is not 0)
            {
                Add(Parameters.PostLogoutRedirectUris, ImmutableArray.CreateRange<string?>(
                    descriptor.PostLogoutRedirectUris.Select(static uri => uri.OriginalString)));
            }

            Add(Parameters.BackchannelLogoutUri, descriptor.BackchannelLogoutUri?.OriginalString);

            Add(Parameters.GrantTypes, ImmutableArray.CreateRange<string?>(descriptor.Permissions
                .Where(static permission => permission.StartsWith(Permissions.Prefixes.GrantType, StringComparison.Ordinal))
                .Select(static permission => permission[Permissions.Prefixes.GrantType.Length..])));

            Add(Parameters.ResponseTypes, ImmutableArray.CreateRange<string?>(descriptor.Permissions
                .Where(static permission => permission.StartsWith(Permissions.Prefixes.ResponseType, StringComparison.Ordinal))
                .Select(static permission => permission[Permissions.Prefixes.ResponseType.Length..])));

            var scopes = descriptor.Permissions
                .Where(static permission => permission.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
                .Select(static permission => permission[Permissions.Prefixes.Scope.Length..])
                .ToList();

            if (scopes.Count is not 0)
            {
                Add(Parameters.Scope, string.Join(' ', scopes));
            }

            if (descriptor.JsonWebKeySet is not null)
            {
                Add(Parameters.Jwks, JsonSerializer.SerializeToElement(
                    descriptor.JsonWebKeySet, OpenIddictSerializer.Default.JsonWebKeySet));
            }

            foreach (var name in StoredClientMetadata)
            {
                if (descriptor.Properties.TryGetValue(name, out JsonElement element))
                {
                    Add(name, element);
                }
            }

            // If the token endpoint authentication method was not stored (e.g because the application was
            // not created using the registration endpoint), infer it from the type of client application.
            Add(Parameters.TokenEndpointAuthMethod, descriptor.ClientType is ClientTypes.Public
                ? ClientAuthenticationMethods.None
                : ClientAuthenticationMethods.ClientSecretBasic);
        }
    }
}
