/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Owin;
using static OpenIddict.Server.Owin.OpenIddictServerOwinConstants;

namespace OpenIddict.Server.Owin;

public static partial class OpenIddictServerOwinHandlers
{
    public static class Registration
    {
        public static ImmutableArray<OpenIddictServerHandlerDescriptor> DefaultHandlers { get; } =
        [
            /*
             * Registration request extraction:
             */
            ExtractJsonRequest.Descriptor,
            ExtractAccessToken<ExtractRegistrationRequestContext>.Descriptor,

            /*
             * Registration response processing:
             */
            AttachHttpResponseCode<ApplyRegistrationResponseContext>.Descriptor,
            AttachOwinResponseChallenge<ApplyRegistrationResponseContext>.Descriptor,
            SuppressFormsAuthenticationRedirect<ApplyRegistrationResponseContext>.Descriptor,
            AttachCacheControlHeader<ApplyRegistrationResponseContext>.Descriptor,
            AttachWwwAuthenticateHeader<ApplyRegistrationResponseContext>.Descriptor,
            ProcessChallengeErrorResponse<ApplyRegistrationResponseContext>.Descriptor,
            ProcessJsonResponse<ApplyRegistrationResponseContext>.Descriptor,

            /*
             * Registration management request extraction:
             */
            ExtractManagementRequest.Descriptor,
            ExtractAccessToken<ExtractRegistrationManagementRequestContext>.Descriptor,

            /*
             * Registration management response processing:
             */
            AttachHttpResponseCode<ApplyRegistrationManagementResponseContext>.Descriptor,
            AttachOwinResponseChallenge<ApplyRegistrationManagementResponseContext>.Descriptor,
            SuppressFormsAuthenticationRedirect<ApplyRegistrationManagementResponseContext>.Descriptor,
            AttachCacheControlHeader<ApplyRegistrationManagementResponseContext>.Descriptor,
            AttachWwwAuthenticateHeader<ApplyRegistrationManagementResponseContext>.Descriptor,
            ProcessChallengeErrorResponse<ApplyRegistrationManagementResponseContext>.Descriptor,
            ProcessJsonResponse<ApplyRegistrationManagementResponseContext>.Descriptor
        ];

        /// <summary>
        /// Contains the logic responsible for extracting registration requests from POST HTTP requests containing a JSON payload.
        /// Note: this handler is not used when the OpenID Connect request is not initially handled by OWIN.
        /// </summary>
        public sealed class ExtractJsonRequest : IOpenIddictServerHandler<ExtractRegistrationRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractRegistrationRequestContext>()
                    .AddFilter<RequireOwinRequest>()
                    .UseSingletonHandler<ExtractJsonRequest>()
                    .SetOrder(ExtractPostRequest<ExtractRegistrationRequestContext>.Descriptor.Order)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ExtractRegistrationRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // This handler only applies to OWIN requests. If The OWIN request cannot be resolved,
                // this may indicate that the request was incorrectly processed by another server stack.
                var request = context.Transaction.GetOwinRequest()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0120));

                // Note: registration requests MUST be sent using POST requests containing a JSON payload.
                // See https://datatracker.ietf.org/doc/html/rfc7591#section-3.1 for more information.
                if (!string.Equals(request.Method, "POST", StringComparison.OrdinalIgnoreCase))
                {
                    context.Logger.LogInformation(6137, SR.GetResourceString(SR.ID6137), request.Method);

                    context.Reject(
                        error: Errors.InvalidRequest,
                        description: SR.GetResourceString(SR.ID2084),
                        uri: SR.FormatID8000(SR.ID2084));

                    return;
                }

                context.Request = await ReadJsonRequestAsync(context, request);
            }
        }

        /// <summary>
        /// Contains the logic responsible for extracting registration management requests from GET, PUT and DELETE HTTP requests.
        /// Note: this handler is not used when the OpenID Connect request is not initially handled by OWIN.
        /// </summary>
        public sealed class ExtractManagementRequest : IOpenIddictServerHandler<ExtractRegistrationManagementRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictServerHandlerDescriptor Descriptor { get; }
                = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractRegistrationManagementRequestContext>()
                    .AddFilter<RequireOwinRequest>()
                    .UseSingletonHandler<ExtractManagementRequest>()
                    .SetOrder(ExtractPostRequest<ExtractRegistrationManagementRequestContext>.Descriptor.Order)
                    .SetType(OpenIddictServerHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public async ValueTask HandleAsync(ExtractRegistrationManagementRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // This handler only applies to OWIN requests. If The OWIN request cannot be resolved,
                // this may indicate that the request was incorrectly processed by another server stack.
                var request = context.Transaction.GetOwinRequest()
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0120));

                // Note: the operation is determined based on the HTTP method used by the client application.
                // See https://datatracker.ietf.org/doc/html/rfc7592#section-2 for more information.
                if (string.Equals(request.Method, "GET", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(request.Method, "DELETE", StringComparison.OrdinalIgnoreCase))
                {
                    context.Operation = string.Equals(request.Method, "GET", StringComparison.OrdinalIgnoreCase)
                        ? OpenIddictServerRegistrationManagementOperation.Read
                        : OpenIddictServerRegistrationManagementOperation.Delete;

                    context.Request = new OpenIddictRequest(
                        from parameter in request.Query
                        let values = new StringValues(parameter.Value)
                        select KeyValuePair.Create(parameter.Key, values));
                }

                else if (string.Equals(request.Method, "PUT", StringComparison.OrdinalIgnoreCase))
                {
                    context.Operation = OpenIddictServerRegistrationManagementOperation.Update;

                    var message = await ReadJsonRequestAsync(context, request);
                    if (message is null)
                    {
                        return;
                    }

                    // Note: the client identifier is typically included both in the JSON payload and in the query string
                    // (as it's part of the registration_client_uri). If both are present, ensure they are identical.
                    var identifier = request.Query[Parameters.ClientId];
                    if (!string.IsNullOrEmpty(identifier))
                    {
                        if (string.IsNullOrEmpty(message.ClientId))
                        {
                            message.ClientId = identifier;
                        }

                        else if (!string.Equals(message.ClientId, identifier, StringComparison.Ordinal))
                        {
                            context.Reject(
                                error: Errors.InvalidRequest,
                                description: SR.FormatID2221(Parameters.ClientId),
                                uri: SR.FormatID8000(SR.ID2221));

                            return;
                        }
                    }

                    context.Request = message;
                }

                else
                {
                    context.Logger.LogInformation(6137, SR.GetResourceString(SR.ID6137), request.Method);

                    context.Reject(
                        error: Errors.InvalidRequest,
                        description: SR.GetResourceString(SR.ID2084),
                        uri: SR.FormatID8000(SR.ID2084));

                    return;
                }
            }
        }

        /// <summary>
        /// Reads the JSON payload of the specified request and rejects the request if it is invalid.
        /// </summary>
        private static async ValueTask<OpenIddictRequest?> ReadJsonRequestAsync(BaseValidatingContext context, IOwinRequest request)
        {
            if (string.IsNullOrEmpty(request.ContentType))
            {
                context.Logger.LogInformation(6138, SR.GetResourceString(SR.ID6138), Headers.ContentType);

                context.Reject(
                    error: Errors.InvalidRequest,
                    description: SR.FormatID2081(Headers.ContentType),
                    uri: SR.FormatID8000(SR.ID2081));

                return null;
            }

            // May have media/type; charset=utf-8, allow partial match.
            if (!request.ContentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
            {
                context.Logger.LogInformation(6139, SR.GetResourceString(SR.ID6139), Headers.ContentType, request.ContentType);

                context.Reject(
                    error: Errors.InvalidRequest,
                    description: SR.FormatID2082(Headers.ContentType),
                    uri: SR.FormatID8000(SR.ID2082));

                return null;
            }

            try
            {
                using var document = await JsonDocument.ParseAsync(request.Body, cancellationToken: context.CancellationToken);
                if (document.RootElement.ValueKind is JsonValueKind.Object)
                {
                    return new OpenIddictRequest(document.RootElement.Clone());
                }
            }

            catch (JsonException)
            {
            }

            context.Reject(
                error: Errors.InvalidRequest,
                description: SR.GetResourceString(SR.ID2220),
                uri: SR.FormatID8000(SR.ID2220));

            return null;
        }
    }
}
