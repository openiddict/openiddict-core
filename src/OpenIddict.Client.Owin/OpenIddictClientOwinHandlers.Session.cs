/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
using Owin;

namespace OpenIddict.Client.Owin;

public static partial class OpenIddictClientOwinHandlers
{
    public static class Session
    {
        public static ImmutableArray<OpenIddictClientHandlerDescriptor> DefaultHandlers { get; } =
        [
            /*
             * End session request processing:
             */
            ProcessQueryRequest.Descriptor,

            /*
             * Post-logout redirection request extraction:
             */
            ExtractGetOrPostRequest<ExtractPostLogoutRedirectionRequestContext>.Descriptor,

            /*
             * Post-logout redirection request handling:
             */
            EnablePassthroughMode<HandlePostLogoutRedirectionRequestContext, RequirePostLogoutRedirectionEndpointPassthroughEnabled>.Descriptor,

            /*
             * Post-logout redirection response handling:
             */
            AttachHttpResponseCode<ApplyPostLogoutRedirectionResponseContext>.Descriptor,
            AttachCacheControlHeader<ApplyPostLogoutRedirectionResponseContext>.Descriptor,
            ProcessPassthroughErrorResponse<ApplyPostLogoutRedirectionResponseContext, RequirePostLogoutRedirectionEndpointPassthroughEnabled>.Descriptor,
            ProcessLocalErrorResponse<ApplyPostLogoutRedirectionResponseContext>.Descriptor,

            /*
             * Backchannel logout request extraction:
             */
            ExtractPostRequest<ExtractBackchannelLogoutRequestContext>.Descriptor,

            /*
             * Backchannel logout request handling:
             */
            EnablePassthroughMode<HandleBackchannelLogoutRequestContext, RequireBackchannelLogoutEndpointPassthroughEnabled>.Descriptor,

            /*
             * Backchannel logout response handling:
             */
            AttachHttpResponseCode<ApplyBackchannelLogoutResponseContext>.Descriptor,
            AttachCacheControlHeader<ApplyBackchannelLogoutResponseContext>.Descriptor,
            ProcessEmptyResponse.Descriptor,
            ProcessJsonResponse<ApplyBackchannelLogoutResponseContext>.Descriptor
        ];

        /// <summary>
        /// Contains the logic responsible for processing end session requests using 302 redirects.
        /// Note: this handler is not used when the OpenID Connect request is not initially handled by OWIN.
        /// </summary>
        public sealed class ProcessQueryRequest : IOpenIddictClientHandler<ApplyEndSessionRequestContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ApplyEndSessionRequestContext>()
                    .AddFilter<RequireOwinRequest>()
                    .UseSingletonHandler<ProcessQueryRequest>()
                    .SetOrder(250_000)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ApplyEndSessionRequestContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                // This handler only applies to OWIN requests. If the HTTP context cannot be resolved,
                // this may indicate that the request was incorrectly processed by another server stack.
                var response = context.Transaction.GetOwinRequest()?.Context.Response
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0120));

                var location = context.EndSessionEndpoint;

                // Note: while initially not allowed by the core OAuth 2.0 specification, multiple parameters
                // with the same name are used by derived drafts like the OAuth 2.0 token exchange specification.
                // For consistency, multiple parameters with the same name are also supported by this endpoint.
                foreach (var (key, value) in
                    from parameter in context.Request.GetParameters()
                    let values = (ImmutableArray<string?>?) parameter.Value
                    where values is not null
                    from value in values.GetValueOrDefault()
                    where !string.IsNullOrEmpty(value)
                    select (parameter.Key, Value: value))
                {
                    location = WebUtilities.AddQueryString(location, key, value);
                }

                response.Redirect(location);
                context.HandleRequest();

                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// Contains the logic responsible for processing backchannel logout responses that don't specify any parameter.
        /// Note: this handler is not used when the OpenID Connect request is not initially handled by OWIN.
        /// </summary>
        public sealed class ProcessEmptyResponse : IOpenIddictClientHandler<ApplyBackchannelLogoutResponseContext>
        {
            /// <summary>
            /// Gets the default descriptor definition assigned to this handler.
            /// </summary>
            public static OpenIddictClientHandlerDescriptor Descriptor { get; }
                = OpenIddictClientHandlerDescriptor.CreateBuilder<ApplyBackchannelLogoutResponseContext>()
                    .AddFilter<RequireOwinRequest>()
                    .UseSingletonHandler<ProcessEmptyResponse>()
                    .SetOrder(ProcessJsonResponse<ApplyBackchannelLogoutResponseContext>.Descriptor.Order - 500)
                    .SetType(OpenIddictClientHandlerType.BuiltIn)
                    .Build();

            /// <inheritdoc/>
            public ValueTask HandleAsync(ApplyBackchannelLogoutResponseContext context)
            {
                ArgumentNullException.ThrowIfNull(context);

                if (context.Response.Count is not 0)
                {
                    return ValueTask.CompletedTask;
                }

                // This handler only applies to OWIN requests. If the HTTP context cannot be resolved,
                // this may indicate that the request was incorrectly processed by another server stack.
                var response = context.Transaction.GetOwinRequest()?.Context.Response
                    ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0120));

                response.StatusCode = 204;
                response.ContentLength = null;
                response.ContentType = null;

                context.Logger.LogInformation(6145, SR.GetResourceString(SR.ID6145));
                context.HandleRequest();

                return ValueTask.CompletedTask;
            }
        }
    }
}
