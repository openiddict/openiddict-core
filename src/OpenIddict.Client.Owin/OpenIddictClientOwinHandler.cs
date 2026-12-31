/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Immutable;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Owin.Security.Infrastructure;
using static OpenIddict.Client.Owin.OpenIddictClientOwinConstants;
using Properties = OpenIddict.Client.Owin.OpenIddictClientOwinConstants.Properties;

namespace OpenIddict.Client.Owin;

/// <summary>
/// Provides the entry point necessary to register the OpenIddict client in an OWIN pipeline.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Advanced)]
public sealed class OpenIddictClientOwinHandler : AuthenticationHandler<AuthenticationOptions>
{
    private readonly IServiceProvider _provider;

    /// <summary>
    /// Creates a new instance of the <see cref="OpenIddictClientOwinHandler"/> class.
    /// </summary>
    /// <param name="provider">The service provider.</param>
    public OpenIddictClientOwinHandler(IServiceProvider provider)
        => _provider = provider ?? throw new ArgumentNullException(nameof(provider));

    /// <inheritdoc/>
    protected override async Task InitializeCoreAsync()
    {
        var dispatcher = _provider.GetRequiredService<IOpenIddictClientDispatcher>();

        // Note: to ensure internal operations are not immediately cancelled when the request is aborted
        // (which may represent a security risk if sensitive operations are in progress), an ad-hoc token
        // source is always created and configured to be triggered 5 seconds after the request is aborted.
        var source = new CancellationTokenSource();
        var registration = Request.CallCancelled.Register(static state =>
            ((CancellationTokenSource) state!).CancelAfter(TimeSpan.FromSeconds(5)), source);

        Response.OnSendingHeaders(static state => ((CancellationTokenSource) state!).Dispose(), source);
        Response.OnSendingHeaders(static state => ((CancellationTokenRegistration) state!).Dispose(), registration);

        // Note: the transaction may be already attached when replaying an OWIN request
        // (e.g when using a status code pages middleware re-invoking the OWIN pipeline).
        var transaction = Context.Get<OpenIddictClientTransaction>(typeof(OpenIddictClientTransaction).FullName);
        if (transaction is null)
        {
            var options = _provider.GetRequiredService<IOptionsMonitor<OpenIddictClientOptions>>();

            // Create a new transaction and attach the OWIN request to make it available to the OWIN handlers.
            transaction = new OpenIddictClientTransaction
            {
                CancellationToken = source.Token,
                Options = options.CurrentValue,
                Properties = { [typeof(IOwinRequest).FullName!] = Request },
                ServiceProvider = _provider
            };

            // Attach the OpenIddict client transaction to the OWIN shared dictionary
            // so that it can retrieved while performing sign-in/sign-out operations.
            Context.Set(typeof(OpenIddictClientTransaction).FullName, transaction);
        }

        var context = new ProcessRequestContext(transaction);
        await dispatcher.DispatchAsync(context);

        // Store the context in the transaction so that it can be retrieved from InvokeAsync().
        transaction.SetProperty(typeof(ProcessRequestContext).FullName!, context);
    }

    /// <inheritdoc/>
    public override async Task<bool> InvokeAsync()
    {
        // Note: due to internal differences between ASP.NET Core and Katana, the request MUST start being processed
        // in InitializeCoreAsync() to ensure the request context is available from AuthenticateCoreAsync() when
        // active authentication is used, as AuthenticateCoreAsync() is always called before InvokeAsync() in this case.

        var dispatcher = _provider.GetRequiredService<IOpenIddictClientDispatcher>();

        var transaction = Context.Get<OpenIddictClientTransaction>(typeof(OpenIddictClientTransaction).FullName)
            ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0315));

        var context = transaction.GetProperty<ProcessRequestContext>(typeof(ProcessRequestContext).FullName!)
            ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0315));

        if (context.IsRequestHandled)
        {
            return true;
        }

        if (context.IsRequestSkipped)
        {
            return false;
        }

        if (context.IsRejected)
        {
            var notification = new ProcessErrorContext(transaction)
            {
                Error = context.Error ?? Errors.InvalidRequest,
                ErrorDescription = context.ErrorDescription,
                ErrorUri = context.ErrorUri,
                Response = new OpenIddictResponse()
            };

            await dispatcher.DispatchAsync(notification);

            if (notification.IsRequestHandled)
            {
                return true;
            }

            if (notification.IsRequestSkipped)
            {
                return false;
            }
            throw new InvalidOperationException(SR.GetResourceString(SR.ID0111));

        }

        return false;
    }

    /// <inheritdoc/>
    protected override async Task<AuthenticationTicket?> AuthenticateCoreAsync()
    {
        var dispatcher = _provider.GetRequiredService<IOpenIddictClientDispatcher>();

        var transaction = Context.Get<OpenIddictClientTransaction>(typeof(OpenIddictClientTransaction).FullName)
            ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0315));

        // Note: in many cases, the authentication token was already validated by the time this action is called
        // (generally later in the pipeline, when using the pass-through mode). To avoid having to re-validate it,
        // the authentication context is resolved from the transaction. If it's not available, a new one is created.
        var context = transaction.GetProperty<ProcessAuthenticationContext>(typeof(ProcessAuthenticationContext).FullName!);
        if (context is null)
        {
            await dispatcher.DispatchAsync(context = new ProcessAuthenticationContext(transaction));

            // Store the context object in the transaction so it can be later retrieved by handlers
            // that want to access the authentication result without triggering a new authentication flow.
            transaction.SetProperty(typeof(ProcessAuthenticationContext).FullName!, context);
        }

        if (context.IsRequestHandled || context.IsRequestSkipped)
        {
            return null;
        }

        if (context.IsRejected)
        {
            // Note: the missing_token error is special-cased to indicate to Katana
            // that no authentication result could be produced due to the lack of token.
            // This also helps reducing the logging noise when no token is specified.
            if (string.Equals(context.Error, Errors.MissingToken, StringComparison.Ordinal))
            {
                return null;
            }

            var properties = CreateAuthenticationProperties();
            properties.Dictionary[Properties.Error] = context.Error;
            properties.Dictionary[Properties.ErrorDescription] = context.ErrorDescription;
            properties.Dictionary[Properties.ErrorUri] = context.ErrorUri;

            return new AuthenticationTicket(new ClaimsIdentity(), properties);
        }

        return new AuthenticationTicket(
            context.MergedPrincipal.Identity as ClaimsIdentity ?? new ClaimsIdentity(),
            CreateAuthenticationProperties());

        AuthenticationProperties CreateAuthenticationProperties()
        {
            var properties = new AuthenticationProperties
            {
                ExpiresUtc = context.StateTokenPrincipal?.GetExpirationDate(),
                IssuedUtc = context.StateTokenPrincipal?.GetCreationDate(),

                // Restore the target link URI that was stored in the state
                // token when the challenge operation started, if available.
                RedirectUri = context.StateTokenPrincipal?.GetClaim(Claims.TargetLinkUri)
            };

            foreach (var property in context.Properties)
            {
                properties.Dictionary[property.Key] = property.Value;
            }

            // Attach the tokens to allow any OWIN component (e.g a controller)
            // to retrieve them (e.g to make an API request to another application).
            //
            // Note: for consistency with the OWIN OpenID Connect middleware, the expiration
            // dates of the backchannel/frontchannel access tokens are also stored as tokens.

            if (!string.IsNullOrEmpty(context.AuthorizationCode))
            {
                properties.Dictionary[Tokens.AuthorizationCode] = context.AuthorizationCode;
            }

            if (!string.IsNullOrEmpty(context.BackchannelAccessToken))
            {
                properties.Dictionary[Tokens.BackchannelAccessToken] = context.BackchannelAccessToken;
            }

            if (context.BackchannelAccessTokenExpirationDate is not null)
            {
                properties.Dictionary[Tokens.BackchannelAccessTokenExpirationDate] =
                    context.BackchannelAccessTokenExpirationDate.Value.ToString("o", CultureInfo.InvariantCulture);
            }

            if (!string.IsNullOrEmpty(context.BackchannelIdentityToken))
            {
                properties.Dictionary[Tokens.BackchannelIdentityToken] = context.BackchannelIdentityToken;
            }

            if (!string.IsNullOrEmpty(context.BackchannelLogoutToken))
            {
                properties.Dictionary[Tokens.BackchannelLogoutToken] = context.BackchannelLogoutToken;
            }

            if (context.BackchannelLogoutTokenExpirationDate is not null)
            {
                properties.Dictionary[Tokens.BackchannelLogoutTokenExpirationDate] =
                    context.BackchannelLogoutTokenExpirationDate.Value.ToString("o", CultureInfo.InvariantCulture);
            }

            if (!string.IsNullOrEmpty(context.FrontchannelAccessToken))
            {
                properties.Dictionary[Tokens.FrontchannelAccessToken] = context.FrontchannelAccessToken;
            }

            if (context.FrontchannelAccessTokenExpirationDate is not null)
            {
                properties.Dictionary[Tokens.FrontchannelAccessTokenExpirationDate] =
                    context.FrontchannelAccessTokenExpirationDate.Value.ToString("o", CultureInfo.InvariantCulture);
            }

            if (!string.IsNullOrEmpty(context.FrontchannelIdentityToken))
            {
                properties.Dictionary[Tokens.FrontchannelIdentityToken] = context.FrontchannelIdentityToken;
            }

            if (!string.IsNullOrEmpty(context.IssuedToken))
            {
                properties.Dictionary[Tokens.IssuedToken] = context.IssuedToken;
            }

            if (context.IssuedTokenExpirationDate is not null)
            {
                properties.Dictionary[Tokens.IssuedTokenExpirationDate] =
                    context.IssuedTokenExpirationDate.Value.ToString("o", CultureInfo.InvariantCulture);
            }

            if (!string.IsNullOrEmpty(context.IssuedTokenType))
            {
                properties.Dictionary[Tokens.IssuedTokenType] = context.IssuedTokenType;
            }

            if (!string.IsNullOrEmpty(context.RefreshToken))
            {
                properties.Dictionary[Tokens.RefreshToken] = context.RefreshToken;
            }

            if (!string.IsNullOrEmpty(context.StateToken))
            {
                properties.Dictionary[Tokens.StateToken] = context.StateToken;
            }

            if (!string.IsNullOrEmpty(context.UserInfoToken))
            {
                properties.Dictionary[Tokens.UserInfoToken] = context.UserInfoToken;
            }

            return properties;
        }
    }

    /// <inheritdoc/>
    protected override async Task TeardownCoreAsync()
    {
        // Note: OWIN authentication handlers cannot reliably write to the response stream
        // from ApplyResponseGrantAsync() or ApplyResponseChallengeAsync() because these methods
        // are susceptible to be invoked from AuthenticationHandler.OnSendingHeaderCallback(),
        // where calling Write() or WriteAsync() on the response stream may result in a deadlock
        // on hosts using streamed responses. To work around this limitation, this handler
        // doesn't implement ApplyResponseGrantAsync() but TeardownCoreAsync(), which is never
        // called by AuthenticationHandler.OnSendingHeaderCallback(). In theory, this would prevent
        // OpenIddictClientOwinMiddleware from both applying the response grant and allowing
        // the next middleware in the pipeline to alter the response stream but in practice,
        // OpenIddictClientOwinMiddleware is assumed to be the only middleware allowed to write
        // to the response stream when a response grant (sign-in/out or challenge) was applied.

        var dispatcher = _provider.GetRequiredService<IOpenIddictClientDispatcher>();
        var options = _provider.GetRequiredService<IOptionsMonitor<OpenIddictClientOwinOptions>>();
        var descriptions = options.CurrentValue.ForwardedAuthenticationTypes;

        // Note: unlike the ASP.NET Core host, the OWIN host MUST check whether the status code
        // corresponds to a challenge response, as LookupChallenge() will always return a non-null
        // value when active authentication is used, even if no challenge was actually triggered.
        var challenge = Helper.LookupChallenge(Options.AuthenticationType, Options.AuthenticationMode)
            ?? LookupForwardedChallenge(Context.Authentication, descriptions);

        if (challenge is not null && Response.StatusCode is 401 or 403)
        {
            var transaction = Context.Get<OpenIddictClientTransaction>(typeof(OpenIddictClientTransaction).FullName)
                ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0315));

            transaction.Properties[typeof(AuthenticationProperties).FullName!] = challenge.Properties ?? new AuthenticationProperties();

            var context = new ProcessChallengeContext(transaction)
            {
                Principal = new ClaimsPrincipal(new ClaimsIdentity()),
                Request = new OpenIddictRequest(),
                Response = new OpenIddictResponse()
            };

            await dispatcher.DispatchAsync(context);

            if (context.IsRequestHandled || context.IsRequestSkipped)
            {
                return;
            }

            if (context.IsRejected)
            {
                var notification = new ProcessErrorContext(transaction)
                {
                    Error = context.Error ?? Errors.InvalidRequest,
                    ErrorDescription = context.ErrorDescription,
                    ErrorUri = context.ErrorUri,
                    Response = new OpenIddictResponse()
                };

                await dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled || context.IsRequestSkipped)
                {
                    return;
                }

                throw new InvalidOperationException(SR.GetResourceString(SR.ID0111));
            }
        }

        var signout = Helper.LookupSignOut(Options.AuthenticationType, Options.AuthenticationMode)
            ?? LookupForwardedSignOut(Context.Authentication, descriptions);

        if (signout is not null)
        {
            var transaction = Context.Get<OpenIddictClientTransaction>(typeof(OpenIddictClientTransaction).FullName)
                ?? throw new InvalidOperationException(SR.GetResourceString(SR.ID0315));

            transaction.Properties[typeof(AuthenticationProperties).FullName!] = signout.Properties ?? new AuthenticationProperties();

            var context = new ProcessSignOutContext(transaction)
            {
                Principal = new ClaimsPrincipal(new ClaimsIdentity()),
                Request = new OpenIddictRequest()
            };

            await dispatcher.DispatchAsync(context);

            if (context.IsRequestHandled || context.IsRequestSkipped)
            {
                return;
            }

            if (context.IsRejected)
            {
                var notification = new ProcessErrorContext(transaction)
                {
                    Error = context.Error ?? Errors.InvalidRequest,
                    ErrorDescription = context.ErrorDescription,
                    ErrorUri = context.ErrorUri,
                    Response = new OpenIddictResponse()
                };

                await dispatcher.DispatchAsync(notification);

                if (notification.IsRequestHandled || context.IsRequestSkipped)
                {
                    return;
                }

                throw new InvalidOperationException(SR.GetResourceString(SR.ID0111));
            }
        }

        static AuthenticationResponseChallenge? LookupForwardedChallenge(
            IAuthenticationManager manager, IReadOnlyList<AuthenticationDescription> descriptions)
        {
            // Note: unlike its server counterpart, the OpenIddict OWIN client authentication handler allows
            // associating additional authentication types to trigger a provider-specific challenge. For that,
            // the authentication types attached to the context are iterated: if a type matches one of the types
            // managed by OpenIddict, a challenge pointing to the OpenIddict OWIN client authentication handler
            // is dynamically forwarded with the appropriate provider name authentication property attached.

            if (manager.AuthenticationResponseChallenge?.AuthenticationTypes is { Length: > 0 } types)
            {
                foreach (var type in types)
                {
                    if (TryGetForwardedAuthenticationType(descriptions, type, out _))
                    {
                        // Ensure no client registration information was attached to the authentication properties.
                        if (manager.AuthenticationResponseChallenge.Properties is AuthenticationProperties properties &&
                           (properties.Dictionary.ContainsKey(Properties.Issuer) ||
                            properties.Dictionary.ContainsKey(Properties.ProviderName) ||
                            properties.Dictionary.ContainsKey(Properties.RegistrationId)))
                        {
                            throw new InvalidOperationException(SR.GetResourceString(SR.ID0417));
                        }

                        return new AuthenticationResponseChallenge(
                            authenticationTypes: [OpenIddictClientOwinDefaults.AuthenticationType],
                            properties         : new AuthenticationProperties(dictionary: new Dictionary<string, string>(
                                manager.AuthenticationResponseChallenge.Properties.Dictionary
                                ?? (ImmutableDictionary<string, string>) [with(StringComparer.Ordinal)], StringComparer.Ordinal)
                                {
                                    [Properties.ProviderName] = type
                                }));
                    }
                }
            }

            return null;
        }

        static AuthenticationResponseRevoke? LookupForwardedSignOut(
            IAuthenticationManager manager, IReadOnlyList<AuthenticationDescription> descriptions)
        {
            // Note: unlike its server counterpart, the OpenIddict OWIN client authentication handler allows
            // associating additional authentication types to trigger a provider-specific sign-out. For that,
            // the authentication types attached to the context are iterated: if a type matches one of the types
            // managed by OpenIddict, a sign-out pointing to the OpenIddict OWIN client authentication handler
            // is dynamically forwarded with the appropriate provider name authentication property attached.

            if (manager.AuthenticationResponseRevoke?.AuthenticationTypes is { Length: > 0 } types)
            {
                foreach (var type in types)
                {
                    if (TryGetForwardedAuthenticationType(descriptions, type, out _))
                    {
                        // Ensure no client registration information was attached to the authentication properties.
                        if (manager.AuthenticationResponseRevoke.Properties is AuthenticationProperties properties &&
                           (properties.Dictionary.ContainsKey(Properties.Issuer) ||
                            properties.Dictionary.ContainsKey(Properties.ProviderName) ||
                            properties.Dictionary.ContainsKey(Properties.RegistrationId)))
                        {
                            throw new InvalidOperationException(SR.GetResourceString(SR.ID0417));
                        }

                        return new AuthenticationResponseRevoke(
                            authenticationTypes: [OpenIddictClientOwinDefaults.AuthenticationType],
                            properties         : new AuthenticationProperties(dictionary: new Dictionary<string, string>(
                                manager.AuthenticationResponseRevoke.Properties.Dictionary
                                ?? (ImmutableDictionary<string, string>) [with(StringComparer.Ordinal)], StringComparer.Ordinal)
                                {
                                    [Properties.ProviderName] = type
                                }));
                    }
                }
            }

            return null;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static bool TryGetForwardedAuthenticationType(IReadOnlyList<AuthenticationDescription> descriptions,
            string type, [NotNullWhen(true)] out AuthenticationDescription? result)
        {
            for (var index = 0; index < descriptions.Count; index++)
            {
                var description = descriptions[index];
                if (string.Equals(description.AuthenticationType, type, StringComparison.Ordinal))
                {
                    result = description;
                    return true;
                }
            }

            result = null;
            return false;
        }
    }
}
