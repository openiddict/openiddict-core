/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictExceptions;

namespace OpenIddict.Server;

/// <summary>
/// Provides high-level APIs for performing various authentication operations.
/// </summary>
public class OpenIddictServerService
{
    private readonly IServiceProvider _provider;

    /// <summary>
    /// Creates a new instance of the <see cref="OpenIddictServerService"/> class.
    /// </summary>
    /// <param name="provider">The service provider.</param>
    public OpenIddictServerService(IServiceProvider provider)
        => _provider = provider ?? throw new ArgumentNullException(nameof(provider));

    /// <summary>
    /// Sends the backchannel logout request and retrieves the corresponding response.
    /// </summary>
    /// <param name="request">The backchannel logout request.</param>
    /// <param name="uri">The uri of the remote backchannel logout endpoint.</param>
    /// <param name="cancellationToken">The <see cref="CancellationToken"/> that can be used to abort the operation.</param>
    /// <returns>The response extracted from the backchannel logout response.</returns>
    internal async ValueTask<OpenIddictResponse> SendBackchannelLogoutRequestAsync(
        OpenIddictRequest request, Uri uri, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(uri);

        if (!uri.IsAbsoluteUri || OpenIddictHelpers.IsImplicitFileUri(uri))
        {
            throw new ArgumentException(SR.GetResourceString(SR.ID0144), nameof(uri));
        }

        cancellationToken.ThrowIfCancellationRequested();

        await using var scope = _provider.CreateAsyncScope();

        var dispatcher = scope.ServiceProvider.GetRequiredService<IOpenIddictServerDispatcher>();
        var options = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>();

        var transaction = new OpenIddictServerTransaction
        {
            CancellationToken = cancellationToken,
            Options = options.CurrentValue,
            ServiceProvider = scope.ServiceProvider
        };

        request = await PrepareBackchannelLogoutRequestAsync();
        request = await ApplyBackchannelLogoutRequestAsync();

        var response = await ExtractBackchannelLogoutResponseAsync();

        return await HandleBackchannelLogoutResponseAsync();

        async ValueTask<OpenIddictRequest> PrepareBackchannelLogoutRequestAsync()
        {
            var context = new PrepareBackchannelLogoutRequestContext(transaction)
            {
                RemoteUri = uri,
                Request = request
            };

            await dispatcher.DispatchAsync(context);

            if (context.IsRejected)
            {
                throw new ProtocolException(
                    SR.FormatID0530(context.Error, context.ErrorDescription, context.ErrorUri),
                    context.Error, context.ErrorDescription, context.ErrorUri);
            }

            return context.Request;
        }

        async ValueTask<OpenIddictRequest> ApplyBackchannelLogoutRequestAsync()
        {
            var context = new ApplyBackchannelLogoutRequestContext(transaction)
            {
                RemoteUri = uri,
                Request = request
            };

            await dispatcher.DispatchAsync(context);

            if (context.IsRejected)
            {
                throw new ProtocolException(
                    SR.FormatID0531(context.Error, context.ErrorDescription, context.ErrorUri),
                    context.Error, context.ErrorDescription, context.ErrorUri);
            }

            context.Logger.LogInformation(6307, SR.GetResourceString(SR.ID6307), context.RemoteUri, context.Request);

            return context.Request;
        }

        async ValueTask<OpenIddictResponse> ExtractBackchannelLogoutResponseAsync()
        {
            var context = new ExtractBackchannelLogoutResponseContext(transaction)
            {
                RemoteUri = uri,
                Request = request
            };

            await dispatcher.DispatchAsync(context);

            if (context.IsRejected)
            {
                throw new ProtocolException(
                    SR.FormatID0532(context.Error, context.ErrorDescription, context.ErrorUri),
                    context.Error, context.ErrorDescription, context.ErrorUri);
            }

            Debug.Assert(context.Response is not null, SR.GetResourceString(SR.ID4007));

            context.Logger.LogInformation(6308, SR.GetResourceString(SR.ID6308), context.RemoteUri, context.Response);

            return context.Response;
        }

        async ValueTask<OpenIddictResponse> HandleBackchannelLogoutResponseAsync()
        {
            var context = new HandleBackchannelLogoutResponseContext(transaction)
            {
                RemoteUri = uri,
                Request = request,
                Response = response
            };

            await dispatcher.DispatchAsync(context);

            if (context.IsRejected)
            {
                throw new ProtocolException(
                    SR.FormatID0533(context.Error, context.ErrorDescription, context.ErrorUri),
                    context.Error, context.ErrorDescription, context.ErrorUri);
            }

            return context.Response;
        }
    }
}
