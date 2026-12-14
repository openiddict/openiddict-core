/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Buffers.Text;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictExceptions;

namespace OpenIddict.Client;

public static partial class OpenIddictClientHandlers
{
    public static class Protection
    {
        public static ImmutableArray<OpenIddictClientHandlerDescriptor> DefaultHandlers { get; } =
        [
            /*
             * Token validation:
             */
            ResolveTokenValidationParameters.Descriptor,
            RemoveDisallowedCharacters.Descriptor,
            ValidateReferenceTokenIdentifier.Descriptor,
            ValidateIdentityModelToken.Descriptor,
            MapInternalClaims.Descriptor,
            RestoreTokenEntryProperties.Descriptor,
            ValidatePrincipal.Descriptor,
            ValidateExpirationDate.Descriptor,
            ValidatePresenters.Descriptor,
            ValidateAudiences.Descriptor,
            ValidateTokenEntry.Descriptor,

            /*
             * Token generation:
             */
            AttachSecurityCredentials.Descriptor,
            CreateTokenEntry.Descriptor,
            AttachTokenSubject.Descriptor,
            AttachTokenMetadata.Descriptor,
            GenerateIdentityModelToken.Descriptor,
            AttachTokenPayload.Descriptor
        ];

        /// <summary>
        /// Contains the logic responsible for resolving the validation parameters used to validate tokens.
        /// </summary>
        public sealed class ResolveTokenValidationParameters : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .UseSingletonHandler<ResolveTokenValidationParameters>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // The OpenIddict client is expected to validate tokens it creates (e.g state tokens) and
                // tokens that are created by one or multiple authorization servers (e.g identity tokens).
                //
                // While state tokens could also be created by the authorization servers themselves,
                // this scenario is currently not supported. To simplify the token validation parameters
                // selection logic, an exception is thrown if multiple token types are considered valid
                // and contain tokens issued by the authorization server and tokens issued by the client.
                //
                // See https://datatracker.ietf.org/doc/html/draft-bradley-oauth-jwt-encoded-state-09#section-4.3
                // for more information.
                if (context.ValidTokenTypes.Count is > 1 &&
                    context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.StateToken))
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0308));
                }

                // Logout tokens require a specific type, unlike other tokens issued by the server.
                // They cannot be combined with types that allow arbitrary typ header values.
                if (context.ValidTokenTypes.Count is > 1 &&
                    context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.BackchannelLogoutToken))
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0308));
                }

                var parameters = context.ValidTokenTypes.Count switch
                {
                    // When only state tokens are considered valid, use the token validation parameters of the client.
                    1 when context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.StateToken)
                        => GetClientTokenValidationParameters(),

                    // Otherwise, use the token validation parameters of the authorization server.
                    _ => GetServerTokenValidationParameters()
                };

                context.SecurityTokenHandler = context.Options.JsonWebTokenHandler;
                context.TokenValidationParameters = parameters;

                return ValueTask.CompletedTask;

                TokenValidationParameters GetClientTokenValidationParameters()
                {
                    var parameters = context.Options.TokenValidationParameters.Clone();

                    parameters.ValidIssuers ??= (context.Options.ClientUri ?? context.BaseUri) switch
                    {
                        null => null,

                        // If the client URI doesn't contain any query/fragment, allow both http://www.fabrikam.com
                        // and http://www.fabrikam.com/ (the recommended URI representation) to be considered valid.
                        // See https://datatracker.ietf.org/doc/html/rfc3986#section-6.2.3 for more information.
                        { AbsolutePath: "/", Query.Length: 0, Fragment.Length: 0 } uri =>
                        [
                            uri.AbsoluteUri, // Uri.AbsoluteUri is normalized and always contains a trailing slash.
                            uri.AbsoluteUri[..^1]
                        ],

                        // When properly normalized, Uri.AbsolutePath should never be empty and should at least
                        // contain a leading slash. While dangerous, System.Uri now offers a way to create a URI
                        // instance without applying the default canonicalization logic. To support such URIs,
                        // a special case is added here to add back the missing trailing slash when necessary.
                        { AbsolutePath.Length: 0, Query.Length: 0, Fragment.Length: 0 } uri =>
                        [
                            uri.AbsoluteUri,
                            uri.AbsoluteUri + "/"
                        ],

                        Uri uri => [uri.AbsoluteUri]
                    };

                    parameters.ValidateIssuer = parameters.ValidIssuers is not null;

                    // For state tokens, only the short "oi_stet+jwt" form is valid.
                    parameters.ValidTypes = [JsonWebTokenTypes.Private.StateToken];

                    return parameters;
                }

                TokenValidationParameters GetServerTokenValidationParameters()
                {
                    var parameters = context.Registration.TokenValidationParameters.Clone();

                    parameters.ValidIssuers ??= context.Configuration.Issuer switch
                    {
                        null => null,

                        // If the issuer URI doesn't contain any query/fragment, allow both http://www.fabrikam.com
                        // and http://www.fabrikam.com/ (the recommended URI representation) to be considered valid.
                        // See https://datatracker.ietf.org/doc/html/rfc3986#section-6.2.3 for more information.
                        { AbsolutePath: "/", Query.Length: 0, Fragment.Length: 0 } uri =>
                        [
                            uri.AbsoluteUri, // Uri.AbsoluteUri is normalized and always contains a trailing slash.
                            uri.AbsoluteUri[..^1]
                        ],

                        // When properly normalized, Uri.AbsolutePath should never be empty and should at least
                        // contain a leading slash. While dangerous, System.Uri now offers a way to create a URI
                        // instance without applying the default canonicalization logic. To support such URIs,
                        // a special case is added here to add back the missing trailing slash when necessary.
                        { AbsolutePath.Length: 0, Query.Length: 0, Fragment.Length: 0 } uri =>
                        [
                            uri.AbsoluteUri,
                            uri.AbsoluteUri + "/"
                        ],

                        Uri uri => [uri.AbsoluteUri]
                    };

                    parameters.ValidateIssuer = parameters.ValidIssuers is not null;

                    // Combine the signing keys registered statically in the token validation parameters
                    // with the signing keys resolved from the OpenID Connect server configuration.
                    parameters.IssuerSigningKeys =
                        parameters.IssuerSigningKeys?.Concat(context.Configuration.SigningKeys) ?? context.Configuration.SigningKeys;

                    // Note: backchannel logout tokens MUST be typed to be considered valid by the OpenIddict client.
                    //
                    // For maximum compatibility, all "typ" values are accepted for other types of JSON Web Tokens,
                    // which typically includes identity tokens but can also include access tokens, authorization
                    // codes or refresh tokens for non-standard implementations that need to read these tokens.
                    //
                    // To prevent token mix-up/confused deputy attacks, additional checks (e.g audience validation)
                    // are expected to be made by specialized handlers later in the token validation processing.
                    if (context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.BackchannelLogoutToken))
                    {
                        // For backchannel logout tokens, both "logout+jwt" and "application/logout+jwt" are valid.
                        parameters.ValidTypes =
                        [
                            JsonWebTokenTypes.BackchannelLogoutToken,
                            JsonWebTokenTypes.Prefixes.Application + JsonWebTokenTypes.BackchannelLogoutToken
                        ];
                    }
                    else
                    {
                        parameters.ValidTypes = null;
                    }

                    return parameters;
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for removing the disallowed characters from the token string, if applicable.
        /// </summary>
        public sealed class RemoveDisallowedCharacters : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .UseSingletonHandler<RemoveDisallowedCharacters>()
                    .SetOrder(ResolveTokenValidationParameters.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // If no character was explicitly added, all characters are considered valid.
                if (context.AllowedCharset.Count is 0)
                {
                    return ValueTask.CompletedTask;
                }

                // Remove the disallowed characters from the token string. If the token is
                // empty after removing all the unwanted characters, return a generic error.
                var token = OpenIddictHelpers.RemoveDisallowedCharacters(context.Token, context.AllowedCharset);
                if (string.IsNullOrEmpty(token))
                {
                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2004),
                        uri: SR.FormatID8000(SR.ID2004));

                    return ValueTask.CompletedTask;
                }

                context.Token = token;

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating reference token identifiers.
        /// Note: this handler is not used when token storage is disabled.
        /// </summary>
        public sealed class ValidateReferenceTokenIdentifier : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .AddFilter<RequireTokenStorageEnabled>()
                    .UseSingletonHandler<ValidateReferenceTokenIdentifier>()
                    .SetOrder(RemoveDisallowedCharacters.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            public async ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // Note: reference tokens are only used for state tokens.
                if (context.ValidTokenTypes.Count is not 1 ||
                   !context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.StateToken))
                {
                    return;
                }

                // If the provided token is a JWT token, avoid making a database lookup.
                if (context.SecurityTokenHandler.CanReadToken(context.Token))
                {
                    return;
                }

                var manager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0318));

                // If the reference token cannot be found, don't return an error to allow another handler to validate it.
                var token = await manager.FindByReferenceIdAsync(context.Token, context.CancellationToken);
                if (token is null)
                {
                    return;
                }

                // If the type associated with the token entry doesn't match one of the expected types, return an error.
                if (!(context.ValidTokenTypes.Count switch
                {
                    0 => true, // If no specific token type is expected, accept all token types at this stage.
                    1 => await manager.HasTypeAsync(token, context.ValidTokenTypes.ElementAt(0), context.CancellationToken),
                    _ => await manager.HasTypeAsync(token, [.. context.ValidTokenTypes], context.CancellationToken)
                }))
                {
                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2004),
                        uri: SR.FormatID8000(SR.ID2004));

                    return;
                }

                var payload = await manager.GetPayloadAsync(token, context.CancellationToken);
                if (string.IsNullOrEmpty(payload))
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0026));
                }

                // Replace the token parameter by the payload resolved from the token entry
                // and store the identifier of the reference token so it can be later
                // used to restore the properties associated with the token.
                context.IsReferenceToken = true;
                context.Token = payload;
                context.TokenId = await manager.GetIdAsync(token, context.CancellationToken);
            }
        }

        /// <summary>
        /// Contains the logic responsible for validating tokens generated using IdentityModel.
        /// </summary>
        public sealed class ValidateIdentityModelToken : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .UseSingletonHandler<ValidateIdentityModelToken>()
                    .SetOrder(ValidateReferenceTokenIdentifier.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // If a principal was already attached, don't overwrite it.
                if (context.Principal is not null)
                {
                    return;
                }

                // If a specific token format is expected, return immediately if it doesn't match the expected value.
                if (context.TokenFormat is not null and not TokenFormats.Private.JsonWebToken)
                {
                    return;
                }

                // If the token cannot be read, don't return an error to allow another handler to validate it.
                if (!context.SecurityTokenHandler.CanReadToken(context.Token))
                {
                    return;
                }

                var result = await context.SecurityTokenHandler.ValidateTokenAsync(context.Token, context.TokenValidationParameters);
                if (!result.IsValid)
                {
                    // If validation failed because of an unrecognized key identifier and a client
                    // registration is available, inform the configuration manager that the configuration
                    // MAY have be refreshed by sending a new discovery request to the authorization server.
                    if (result.Exception is SecurityTokenSignatureKeyNotFoundException &&
                        context.Registration.ConfigurationManager is not null)
                    {
                        context.Registration.ConfigurationManager.RequestRefresh();
                    }

                    context.Logger.LogTrace(6000, result.Exception, SR.GetResourceString(SR.ID6000), context.Token);

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: result.Exception switch
                        {
                            SecurityTokenInvalidTypeException          => SR.GetResourceString(SR.ID2089),
                            SecurityTokenInvalidIssuerException        => SR.GetResourceString(SR.ID2088),
                            SecurityTokenSignatureKeyNotFoundException => SR.GetResourceString(SR.ID2090),
                            SecurityTokenInvalidSignatureException     => SR.GetResourceString(SR.ID2091),

                            _ => SR.GetResourceString(SR.ID2004)
                        },
                        uri: result.Exception switch
                        {
                            SecurityTokenInvalidTypeException          => SR.FormatID8000(SR.ID2089),
                            SecurityTokenInvalidIssuerException        => SR.FormatID8000(SR.ID2088),
                            SecurityTokenSignatureKeyNotFoundException => SR.FormatID8000(SR.ID2090),
                            SecurityTokenInvalidSignatureException     => SR.FormatID8000(SR.ID2091),

                            _ => SR.FormatID8000(SR.ID2004)
                        });

                    return;
                }

                // Get the JWT token. If the token is encrypted using JWE, retrieve the inner token.
                var token = (JsonWebToken) result.SecurityToken;
                if (token.InnerToken is not null)
                {
                    token = token.InnerToken;
                }

                ClaimsIdentity identity;

                // If the token is not a state token and a different claims issuer value was set,
                // override the issuer attached to all the claims returned by IdentityModel.
                if (!string.Equals(result.TokenType, JsonWebTokenTypes.Private.StateToken, StringComparison.OrdinalIgnoreCase) &&
                    (context.Registration.ClaimsIssuer ?? context.Registration.ProviderName) is { Length: > 0 } issuer &&
                    !string.Equals(issuer, context.Registration.Issuer?.AbsoluteUri, StringComparison.Ordinal))
                {
                    identity = new ClaimsIdentity(
                        result.ClaimsIdentity.AuthenticationType,
                        result.ClaimsIdentity.NameClaimType,
                        result.ClaimsIdentity.RoleClaimType);

                    foreach (var claim in result.ClaimsIdentity.Claims)
                    {
                        // Exclude claims starting with "oi_" from tokens that are not fully trusted.
                        if (claim.Type.StartsWith(Claims.Prefixes.Private, StringComparison.Ordinal))
                        {
                            continue;
                        }

                        identity.AddClaim(new Claim(claim.Type, claim.Value, claim.ValueType, issuer, issuer, identity));
                    }
                }

                else
                {
                    identity = result.ClaimsIdentity.Clone(claim => claim switch
                    {
                        // Exclude claims starting with "oi_", unless the token is a state token.
                        { Type: string type } when type.StartsWith(Claims.Prefixes.Private, StringComparison.Ordinal) &&
                            !string.Equals(result.TokenType, JsonWebTokenTypes.Private.StateToken, StringComparison.OrdinalIgnoreCase) => false,

                        _ => true // Allow any other claim.
                    });
                }

                // Attach the principal extracted from the token to the validation context and store
                // the token type (resolved from "typ" or "token_usage") as a special private claim.
                context.Principal = new ClaimsPrincipal(identity).SetTokenType(result.TokenType switch
                {
                    null or { Length: 0 } => throw new InvalidOperationException(SR.GetResourceString(SR.ID0025)),

                    // Both "logout+jwt" and "application/logout+jwt" are supported for backchannel logout tokens.
                    string type when
                        string.Equals(type, JsonWebTokenTypes.BackchannelLogoutToken, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(type, JsonWebTokenTypes.Prefixes.Application + JsonWebTokenTypes.BackchannelLogoutToken, StringComparison.OrdinalIgnoreCase)
                        => TokenTypeIdentifiers.Private.BackchannelLogoutToken,

                    // Only the short "oi_stet+jwt" form is supported for state tokens.
                    string type when
                        string.Equals(type, JsonWebTokenTypes.Private.StateToken, StringComparison.OrdinalIgnoreCase)
                        => TokenTypeIdentifiers.Private.StateToken,

                    // Tokens other than state and backchannel logout tokens are assumed to be of the
                    // type expected by the authentication routine. Additional checks like audience
                    // validation can be implemented to prevent token mix-up/confused deputy attacks.
                    _ when context.ValidTokenTypes.Count is 1 &&
                        !context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.StateToken) &&
                        !context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.BackchannelLogoutToken)
                            => context.ValidTokenTypes.Single(),

                    _ => throw new InvalidOperationException(SR.GetResourceString(SR.ID0308))
                });

                // Store the resolved signing algorithm from the token and attach it to the principal.
                context.Principal.SetClaim(Claims.Private.SigningAlgorithm, token.Alg);

                // Attach the token validation to the validation context so that it can be used by
                // the other handlers to extract additional information from the token if necessary.
                context.TokenValidationResult = result;

                context.Logger.LogTrace(6001, SR.GetResourceString(SR.ID6001), context.Token, context.Principal.Claims);
            }
        }

        /// <summary>
        /// Contains the logic responsible for mapping internal claims used by OpenIddict.
        /// </summary>
        public sealed class MapInternalClaims : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .UseSingletonHandler<MapInternalClaims>()
                    .SetOrder(ValidateIdentityModelToken.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Principal is null)
                {
                    return ValueTask.CompletedTask;
                }

                if (context.Principal.HasTokenType(TokenTypeIdentifiers.Private.StateToken))
                {
                    // Always resolve the token identifier from the claim in case no
                    // token entry is available to restore it from the database.
                    context.TokenId = context.Principal.GetTokenId();
                }

                // In OpenIddict 3.0, the creation date of a token is stored in "oi_crt_dt".
                // If the claim doesn't exist, try to infer it from the standard "iat" JWT claim.
                if (!context.Principal.HasClaim(Claims.Private.CreationDate))
                {
                    var date = context.Principal.GetClaim(Claims.IssuedAt);
                    if (!string.IsNullOrEmpty(date) &&
                        long.TryParse(date, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
                    {
                        context.Principal.SetCreationDate(DateTimeOffset.FromUnixTimeSeconds(value));
                    }
                }

                // In OpenIddict 3.0, the expiration date of a token is stored in "oi_exp_dt".
                // If the claim doesn't exist, try to infer it from the standard "exp" JWT claim.
                if (!context.Principal.HasClaim(Claims.Private.ExpirationDate))
                {
                    var date = context.Principal.GetClaim(Claims.ExpiresAt);
                    if (!string.IsNullOrEmpty(date) &&
                        long.TryParse(date, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
                    {
                        context.Principal.SetExpirationDate(DateTimeOffset.FromUnixTimeSeconds(value));
                    }
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for restoring the properties associated with a token entry.
        /// Note: this handler is not used when token storage is disabled.
        /// </summary>
        public sealed class RestoreTokenEntryProperties : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .AddFilter<RequireTokenStorageEnabled>()
                    .UseSingletonHandler<RestoreTokenEntryProperties>()
                    .SetOrder(MapInternalClaims.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            public async ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Principal is null)
                {
                    return;
                }

                // Note: token entries are only used for state tokens.
                if (context.ValidTokenTypes.Count is not 1 ||
                   !context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.StateToken))
                {
                    return;
                }

                // Extract the token identifier from the authentication principal.
                //
                // If no token identifier can be found, this indicates that the token
                // has no backing database entry (e.g if token storage was disabled).
                var identifier = context.Principal.GetTokenId();
                if (string.IsNullOrEmpty(identifier))
                {
                    return;
                }

                var manager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0318));

                // If the token entry cannot be found, return a generic error.
                var token = await manager.FindByIdAsync(identifier, context.CancellationToken);
                if (token is null)
                {
                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2019),
                        uri: SR.FormatID8000(SR.ID2019));

                    return;
                }

                // If the token was not validated as a reference token but has a reference identifier attached, this
                // may indicate that the payload stored in the database has leaked and is being used as a regular,
                // non-reference token. To prevent this, reject the token if the reference identifier is not null.
                if (!context.IsReferenceToken && !string.IsNullOrEmpty(await manager.GetReferenceIdAsync(token, context.CancellationToken)))
                {
                    context.Logger.LogWarning(6292, SR.GetResourceString(SR.ID6292), await manager.GetIdAsync(token, context.CancellationToken));

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2019),
                        uri: SR.FormatID8000(SR.ID2019));

                    return;
                }

                // Restore the creation/expiration dates/identifiers from the token entry metadata.
                context.Principal
                    .SetCreationDate(await manager.GetCreationDateAsync(token, context.CancellationToken))
                    .SetExpirationDate(await manager.GetExpirationDateAsync(token, context.CancellationToken))
                    .SetTokenId(context.TokenId = await manager.GetIdAsync(token, context.CancellationToken))
                    .SetTokenType(await manager.GetTypeAsync(token, context.CancellationToken));
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting tokens for which no valid principal could be resolved.
        /// </summary>
        public sealed class ValidatePrincipal : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .UseSingletonHandler<ValidatePrincipal>()
                    .SetOrder(RestoreTokenEntryProperties.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Principal is null)
                {
                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2004),
                        uri: SR.FormatID8000(SR.ID2004));

                    return ValueTask.CompletedTask;
                }

                // When using JWT or Data Protection tokens, the correct token type is always enforced by IdentityModel
                // (using the "typ" header) or by ASP.NET Core Data Protection (using per-token-type purposes strings).
                // To ensure tokens deserialized using a custom routine are of the expected type, a manual check is used,
                // which requires that a special claim containing the token type be present in the security principal.
                var type = context.Principal.GetTokenType();
                if (string.IsNullOrEmpty(type))
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0004));
                }

                if (context.ValidTokenTypes.Count is > 0 && !context.ValidTokenTypes.Contains(type))
                {
                    throw new InvalidOperationException(SR.FormatID0005(type, string.Join(", ", context.ValidTokenTypes)));
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting expired tokens.
        /// </summary>
        public sealed class ValidateExpirationDate : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .AddFilter<RequireTokenLifetimeValidationEnabled>()
                    .UseSingletonHandler<ValidateExpirationDate>()
                    .SetOrder(ValidatePrincipal.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Principal is { Identity: ClaimsIdentity }, SR.GetResourceString(SR.ID4006));

                if (context.Principal.GetExpirationDate() is DateTimeOffset date &&
                    date + context.TokenValidationParameters.ClockSkew < context.Options.TimeProvider.GetUtcNow())
                {
                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2019),
                        uri: SR.FormatID8000(SR.ID2019));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting tokens that can't be used by the caller.
        /// </summary>
        public sealed class ValidatePresenters : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .AddFilter<RequireTokenPresenterValidationEnabled>()
                    .UseSingletonHandler<ValidatePresenters>()
                    .SetOrder(ValidateExpirationDate.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Principal is { Identity: ClaimsIdentity }, SR.GetResourceString(SR.ID4006));

                // If the token doesn't have any presenter attached, return an error.
                var presenters = context.Principal.GetPresenters();
                if (presenters.IsDefaultOrEmpty)
                {
                    context.Logger.LogInformation(6264, SR.GetResourceString(SR.ID6264));

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2184),
                        uri: SR.FormatID8000(SR.ID2184));

                    return ValueTask.CompletedTask;
                }

                // If the token doesn't include any registered presenter, return an error.
                if (!OpenIddictHelpers.IncludesAnyFromSet(presenters, context.ValidPresenters))
                {
                    context.Logger.LogInformation(6265, SR.GetResourceString(SR.ID6265));

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2185),
                        uri: SR.FormatID8000(SR.ID2185));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting tokens issued for different recipients.
        /// </summary>
        public sealed class ValidateAudiences : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .AddFilter<RequireTokenAudienceValidationEnabled>()
                    .UseSingletonHandler<ValidateAudiences>()
                    .SetOrder(ValidatePresenters.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Principal is { Identity: ClaimsIdentity }, SR.GetResourceString(SR.ID4006));

                // If the token doesn't have any audience attached, return an error.
                var audiences = context.Principal.GetAudiences();
                if (audiences.IsDefaultOrEmpty)
                {
                    context.Logger.LogInformation(6266, SR.GetResourceString(SR.ID6266));

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2093),
                        uri: SR.FormatID8000(SR.ID2093));

                    return ValueTask.CompletedTask;
                }

                // If the token doesn't include any registered audience, return an error.
                if (!OpenIddictHelpers.IncludesAnyFromSet(audiences, context.ValidAudiences))
                {
                    context.Logger.LogInformation(6267, SR.GetResourceString(SR.ID6267));

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2094),
                        uri: SR.FormatID8000(SR.ID2094));

                    return ValueTask.CompletedTask;
                }

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for rejecting tokens whose
        /// associated token entry is no longer valid (e.g was revoked).
        /// Note: this handler is not used when token storage is disabled.
        /// </summary>
        public sealed class ValidateTokenEntry : IOpenIddictClientHandler<ValidateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
                    .AddFilter<RequireTokenStorageEnabled>()
                    .AddFilter<RequireTokenIdResolved>()
                    .UseSingletonHandler<ValidateTokenEntry>()
                    .SetOrder(ValidateAudiences.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ValidateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                Debug.Assert(context.Principal is { Identity: ClaimsIdentity }, SR.GetResourceString(SR.ID4006));
                Debug.Assert(!string.IsNullOrEmpty(context.TokenId), SR.GetResourceString(SR.ID4017));

                var manager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0318));

                var token = await manager.FindByIdAsync(context.TokenId, context.CancellationToken)
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0021));

                if (await manager.HasStatusAsync(token, Statuses.Redeemed, context.CancellationToken))
                {
                    context.Logger.LogInformation(6002, SR.GetResourceString(SR.ID6002), context.TokenId);

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: context.Principal.GetTokenType() switch
                        {
                            TokenTypeIdentifiers.Private.StateToken => SR.GetResourceString(SR.ID2139),

                            _ => SR.GetResourceString(SR.ID2013)
                        },
                        uri: context.Principal.GetTokenType() switch
                        {
                            TokenTypeIdentifiers.Private.StateToken => SR.FormatID8000(SR.ID2139),

                            _ => SR.FormatID8000(SR.ID2013)
                        });

                    return;
                }

                if (!await manager.HasStatusAsync(token, Statuses.Valid, context.CancellationToken))
                {
                    context.Logger.LogInformation(6005, SR.GetResourceString(SR.ID6005), context.TokenId);

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2019),
                        uri: SR.FormatID8000(SR.ID2019));

                    return;
                }
            }
        }

        /// <summary>
        /// Contains the logic responsible for resolving the signing and encryption credentials used to protect tokens.
        /// </summary>
        public sealed class AttachSecurityCredentials : IOpenIddictClientHandler<GenerateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
                    .UseSingletonHandler<AttachSecurityCredentials>()
                    .SetOrder(int.MinValue + 100_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(GenerateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                context.SecurityTokenHandler = context.Options.JsonWebTokenHandler;

                context.EncryptionCredentials = context.TokenType switch
                {
                    // For client assertions, use the encryption credentials
                    // configured for the client registration, if available.
                    TokenTypeIdentifiers.Private.ClientAssertion
                        => context.Registration.EncryptionCredentials.FirstOrDefault(),

                    // For other types of tokens, use the global encryption credentials.
                    _ => context.Options.EncryptionCredentials[0]
                };

                context.SigningCredentials = context.TokenType switch
                {
                    // For client assertions, use the signing credentials configured for the client registration.
                    TokenTypeIdentifiers.Private.ClientAssertion
                        => context.Registration.SigningCredentials[0],

                    // For other types of tokens, use the global signing credentials.
                    _ => context.Options.SigningCredentials[0]
                };

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for creating a token entry.
        /// Note: this handler is not used when token storage is disabled.
        /// </summary>
        public sealed class CreateTokenEntry : IOpenIddictClientHandler<GenerateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
                    .AddFilter<RequireTokenStorageEnabled>()
                    .AddFilter<RequireTokenEntryCreated>()
                    .UseSingletonHandler<CreateTokenEntry>()
                    .SetOrder(AttachSecurityCredentials.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(GenerateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var descriptor = new OpenIddictTokenDescriptor
                {
                    AuthorizationId = context.Principal.GetAuthorizationId(),
                    CreationDate = context.Principal.GetCreationDate(),
                    ExpirationDate = context.Principal.GetExpirationDate(),
                    Principal = context.Principal,
                    Status = Statuses.Valid,
                    Subject = null,
                    Type = context.TokenType
                };

                // Tokens produced by the client stack cannot have an application attached.

                var manager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0318));

                var token = await manager.CreateAsync(descriptor, context.CancellationToken)
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0019));

                var identifier = await manager.GetIdAsync(token, context.CancellationToken);

                // Attach the token identifier to the principal so that it can be stored in the token.
                context.Principal.SetTokenId(identifier);

                context.Logger.LogTrace(6012, SR.GetResourceString(SR.ID6012), context.TokenType, identifier);
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the subject to the security token descriptor.
        /// </summary>
        public sealed class AttachTokenSubject : IOpenIddictClientHandler<GenerateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
                    .UseSingletonHandler<AttachTokenSubject>()
                    .SetOrder(CreateTokenEntry.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(GenerateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Principal is not { Identity: ClaimsIdentity } principal)
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0022));
                }

                // Clone the principal and exclude the private claims mapped to standard JWT claims.
                principal = context.Principal.Clone(claim => claim.Type switch
                {
                    Claims.Private.CreationDate or Claims.Private.ExpirationDate or
                    Claims.Private.Issuer       or Claims.Private.TokenType => false,

                    Claims.Private.Audience when context.TokenType is
                        TokenTypeIdentifiers.Private.ClientAssertion or
                        TokenTypeIdentifiers.Private.StateToken => false,

                    _ => true
                });

                Debug.Assert(principal is { Identity: ClaimsIdentity }, SR.GetResourceString(SR.ID4006));

                context.SecurityTokenDescriptor.Subject = (ClaimsIdentity) principal.Identity;

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching metadata claims to the security token descriptor, if necessary.
        /// </summary>
        public sealed class AttachTokenMetadata : IOpenIddictClientHandler<GenerateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
                    .UseSingletonHandler<AttachTokenMetadata>()
                    .SetOrder(AttachTokenSubject.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(GenerateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var claims = context.SecurityTokenDescriptor.Claims is not null
                    ? new Dictionary<string, object>(context.SecurityTokenDescriptor.Claims, StringComparer.Ordinal)
                    : new Dictionary<string, object>(StringComparer.Ordinal);

                // For client assertions, set the public audience claims
                // using the private audience claims from the security principal.
                if (context.TokenType is TokenTypeIdentifiers.Private.ClientAssertion)
                {
                    var audiences = context.Principal.GetAudiences();
                    if (audiences.Any())
                    {
                        claims.Add(Claims.Audience, audiences.Length switch
                        {
                            1 => audiences.ElementAt(0),
                            _ => audiences
                        });
                    }
                }

                context.SecurityTokenDescriptor.Claims = claims;
                context.SecurityTokenDescriptor.Expires = context.Principal.GetExpirationDate()?.UtcDateTime;
                context.SecurityTokenDescriptor.IssuedAt = context.Principal.GetCreationDate()?.UtcDateTime;
                context.SecurityTokenDescriptor.Issuer = context.Principal.GetClaim(Claims.Private.Issuer);
                context.SecurityTokenDescriptor.TokenType = context.TokenType switch
                {
                    null or { Length: 0 } => throw new InvalidOperationException(SR.GetResourceString(SR.ID0025)),

                    // Note: OpenIddict 7.0 and higher no uses the generic "JWT" value for client assertions
                    // but uses the new standard "client-authentication+jwt" type instead, as defined in the
                    // https://www.ietf.org/archive/id/draft-ietf-oauth-rfc7523bis-01.html#name-updates-to-rfc-7523
                    // specification.
                    TokenTypeIdentifiers.Private.ClientAssertion => JsonWebTokenTypes.ClientAuthentication,

                    TokenTypeIdentifiers.Private.StateToken => JsonWebTokenTypes.Private.StateToken,

                    string type => type
                };

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for generating a token using IdentityModel.
        /// </summary>
        public sealed class GenerateIdentityModelToken : IOpenIddictClientHandler<GenerateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
                    .AddFilter<RequireJsonWebTokenFormat>()
                    .UseSingletonHandler<GenerateIdentityModelToken>()
                    .SetOrder(AttachTokenMetadata.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(GenerateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // If a token was already attached by another handler, don't overwrite it.
                if (!string.IsNullOrEmpty(context.Token))
                {
                    return ValueTask.CompletedTask;
                }

                context.Token = context.SecurityTokenHandler.CreateToken(context.SecurityTokenDescriptor);

                context.Logger.LogTrace(6013, SR.GetResourceString(SR.ID6013), context.TokenType,
                    context.Token, context.SecurityTokenDescriptor.Subject?.Claims ?? []);

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for attaching the token payload to the token entry.
        /// Note: this handler is not used when token storage is disabled.
        /// </summary>
        public sealed class AttachTokenPayload : IOpenIddictClientHandler<GenerateTokenContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
                    .AddFilter<RequireTokenStorageEnabled>()
                    .AddFilter<RequireTokenPayloadPersisted>()
                    .UseSingletonHandler<AttachTokenPayload>()
                    .SetOrder(GenerateIdentityModelToken.Descriptor.Order + 1_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(GenerateTokenContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                var identifier = context.Principal.GetTokenId();
                if (string.IsNullOrEmpty(identifier))
                {
                    throw new InvalidOperationException(SR.GetResourceString(SR.ID0009));
                }

                var manager = context.ServiceProvider.GetService<IOpenIddictTokenManager>()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0318));

                var token = await manager.FindByIdAsync(identifier, context.CancellationToken)
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0021));

                var descriptor = new OpenIddictTokenDescriptor();
                await manager.PopulateAsync(descriptor, token, context.CancellationToken);

                // Attach the generated token to the token entry.
                descriptor.Payload = context.Token;
                descriptor.Principal = context.Principal;

                if (context.IsReferenceToken)
                {
                    descriptor.ReferenceId = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(count: 256 / 8));
                }

                try
                {
                    await manager.UpdateAsync(token, descriptor, context.CancellationToken);
                }

                // Note: a concurrency exception may be thrown if the token entry was concurrently
                // updated (for instance, if the token entry was revoked immediately after the entry
                // was created but before the payload was attached): in this case, swallow the exception
                // and mark the operation as failed to ensure a proper OAuth 2.0 error is returned.
                catch (ConcurrencyException exception)
                {
                    context.Logger.LogDebug(6306, exception, SR.GetResourceString(SR.ID6306), identifier);

                    context.Reject(
                        error: Errors.InvalidToken,
                        description: SR.GetResourceString(SR.ID2019),
                        uri: SR.FormatID8000(SR.ID2019));

                    return;
                }

                context.Logger.LogTrace(6014, SR.GetResourceString(SR.ID6014), context.Token, identifier, context.TokenType);

                // Replace the returned token by the reference identifier, if applicable.
                if (context.IsReferenceToken)
                {
                    context.Token = descriptor.ReferenceId;
                    context.Logger.LogTrace(6015, SR.GetResourceString(SR.ID6015), descriptor.ReferenceId, identifier, context.TokenType);
                }
            }
        }
    }
}
