/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Immutable;

namespace OpenIddict.Server.SystemNetHttp;

public static partial class OpenIddictServerSystemNetHttpHandlers
{
    public static class Session
    {
        public static ImmutableArray<OpenIddictServerHandlerDescriptor> DefaultHandlers { get; } =
        [
            /*
             * Backchannel logout request processing:
             */
            CreateHttpClient<PrepareBackchannelLogoutRequestContext>.Descriptor,
            PreparePostHttpRequest<PrepareBackchannelLogoutRequestContext>.Descriptor,
            AttachHttpVersion<PrepareBackchannelLogoutRequestContext>.Descriptor,
            AttachJsonAcceptHeaders<PrepareBackchannelLogoutRequestContext>.Descriptor,
            AttachUserAgentHeader<PrepareBackchannelLogoutRequestContext>.Descriptor,
            AttachFromHeader<PrepareBackchannelLogoutRequestContext>.Descriptor,
            AttachBasicAuthenticationCredentials<PrepareBackchannelLogoutRequestContext>.Descriptor,
            AttachHttpParameters<PrepareBackchannelLogoutRequestContext>.Descriptor,
            SendHttpRequest<ApplyBackchannelLogoutRequestContext>.Descriptor,
            DisposeHttpRequest<ApplyBackchannelLogoutRequestContext>.Descriptor,

            /*
             * Backchannel logout response processing:
             */
            DecompressResponseContent<ExtractBackchannelLogoutResponseContext>.Descriptor,
            ExtractJsonHttpResponse<ExtractBackchannelLogoutResponseContext>.Descriptor,
            ExtractWwwAuthenticateHeader<ExtractBackchannelLogoutResponseContext>.Descriptor,
            ExtractEmptyHttpResponse<ExtractBackchannelLogoutResponseContext>.Descriptor,
            ValidateHttpResponse<ExtractBackchannelLogoutResponseContext>.Descriptor,
            DisposeHttpResponse<ExtractBackchannelLogoutResponseContext>.Descriptor
        ];
    }
}
