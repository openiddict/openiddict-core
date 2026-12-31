

/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Moq;
using OpenIddict.Core;
using Xunit;
using Xunit.Abstractions;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers;
using static OpenIddict.Server.OpenIddictServerHandlers.Protection;

namespace OpenIddict.Server.IntegrationTests;

public abstract partial class OpenIddictServerIntegrationTests
{
    protected OpenIddictServerIntegrationTests(ITestOutputHelper outputHelper)
    {
        OutputHelper = outputHelper;
    }

    protected ITestOutputHelper OutputHelper { get; }

    [Theory]
    [InlineData("/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/authorize", OpenIddictServerEndpointType.Authorization)]
    [InlineData("/CONNECT/AUTHORIZE", OpenIddictServerEndpointType.Authorization)]
    [InlineData("/connect/authorize/", OpenIddictServerEndpointType.Authorization)]
    [InlineData("/CONNECT/AUTHORIZE/", OpenIddictServerEndpointType.Authorization)]
    [InlineData("/connect/authorize/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/AUTHORIZE/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/authorize/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/AUTHORIZE/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.well-known/openid-configuration", OpenIddictServerEndpointType.Configuration)]
    [InlineData("/.WELL-KNOWN/OPENID-CONFIGURATION", OpenIddictServerEndpointType.Configuration)]
    [InlineData("/.well-known/openid-configuration/", OpenIddictServerEndpointType.Configuration)]
    [InlineData("/.WELL-KNOWN/OPENID-CONFIGURATION/", OpenIddictServerEndpointType.Configuration)]
    [InlineData("/.well-known/openid-configuration/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.WELL-KNOWN/OPENID-CONFIGURATION/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.well-known/openid-configuration/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.WELL-KNOWN/OPENID-CONFIGURATION/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/device", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("/CONNECT/DEVICE", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("/connect/device/", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("/CONNECT/DEVICE/", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("/connect/device/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/DEVICE/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/device/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/DEVICE/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/endsession", OpenIddictServerEndpointType.EndSession)]
    [InlineData("/CONNECT/ENDSESSION", OpenIddictServerEndpointType.EndSession)]
    [InlineData("/connect/endsession/", OpenIddictServerEndpointType.EndSession)]
    [InlineData("/CONNECT/ENDSESSION/", OpenIddictServerEndpointType.EndSession)]
    [InlineData("/connect/endsession/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/ENDSESSION/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/endsession/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/ENDSESSION/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/verification", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("/CONNECT/VERIFICATION", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("/connect/verification/", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("/CONNECT/VERIFICATION/", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("/connect/verification/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/VERIFICATION/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/verification/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/VERIFICATION/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/introspect", OpenIddictServerEndpointType.Introspection)]
    [InlineData("/CONNECT/INTROSPECT", OpenIddictServerEndpointType.Introspection)]
    [InlineData("/connect/introspect/", OpenIddictServerEndpointType.Introspection)]
    [InlineData("/CONNECT/INTROSPECT/", OpenIddictServerEndpointType.Introspection)]
    [InlineData("/connect/introspect/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/INTROSPECT/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/introspect/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/INTROSPECT/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.well-known/jwks", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("/.WELL-KNOWN/JWKS", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("/.well-known/jwks/", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("/.WELL-KNOWN/JWKS/", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("/.well-known/jwks/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.WELL-KNOWN/JWKS/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.well-known/jwks/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/.WELL-KNOWN/JWKS/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/par", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("/CONNECT/PAR", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("/connect/par/", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("/CONNECT/PAR/", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("/connect/par/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/PAR/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/par/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/PAR/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/revoke", OpenIddictServerEndpointType.Revocation)]
    [InlineData("/CONNECT/REVOKE", OpenIddictServerEndpointType.Revocation)]
    [InlineData("/connect/revoke/", OpenIddictServerEndpointType.Revocation)]
    [InlineData("/CONNECT/REVOKE/", OpenIddictServerEndpointType.Revocation)]
    [InlineData("/connect/revoke/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/REVOKE/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/revoke/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/REVOKE/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/token", OpenIddictServerEndpointType.Token)]
    [InlineData("/CONNECT/TOKEN", OpenIddictServerEndpointType.Token)]
    [InlineData("/connect/token/", OpenIddictServerEndpointType.Token)]
    [InlineData("/CONNECT/TOKEN/", OpenIddictServerEndpointType.Token)]
    [InlineData("/connect/token/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/TOKEN/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/token/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/TOKEN/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/userinfo", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("/CONNECT/USERINFO", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("/connect/userinfo/", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("/CONNECT/USERINFO/", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("/connect/userinfo/subpath", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/USERINFO/SUBPATH", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/connect/userinfo/subpath/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/CONNECT/USERINFO/SUBPATH/", OpenIddictServerEndpointType.Unknown)]
    public async Task ProcessRequest_MatchesCorrespondingRelativeEndpoint(string path, OpenIddictServerEndpointType type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<HandleEndUserVerificationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.Equal(type, context.EndpointType);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync(path, new OpenIddictRequest());
    }

    [Theory]
    [InlineData("https://localhost/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:443/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST/CONNECT", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:443/connect", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:443/connect/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/authorize", OpenIddictServerEndpointType.Authorization)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/AUTHORIZE", OpenIddictServerEndpointType.Authorization)]
    [InlineData("https://localhost/connect/authorize/", OpenIddictServerEndpointType.Authorization)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/AUTHORIZE/", OpenIddictServerEndpointType.Authorization)]
    [InlineData("https://localhost:443/connect/authorize", OpenIddictServerEndpointType.Authorization)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/AUTHORIZE", OpenIddictServerEndpointType.Authorization)]
    [InlineData("https://localhost:443/connect/authorize/", OpenIddictServerEndpointType.Authorization)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/AUTHORIZE/", OpenIddictServerEndpointType.Authorization)]
    [InlineData("https://fabrikam.com/connect/authorize", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/AUTHORIZE", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/authorize/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/AUTHORIZE/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/authorize", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/AUTHORIZE", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/authorize/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/AUTHORIZE/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/.well-known/openid-configuration", OpenIddictServerEndpointType.Configuration)]
    [InlineData("HTTPS://LOCALHOST/.WELL-KNOWN/OPENID-CONFIGURATION", OpenIddictServerEndpointType.Configuration)]
    [InlineData("https://localhost/.well-known/openid-configuration/", OpenIddictServerEndpointType.Configuration)]
    [InlineData("HTTPS://LOCALHOST/.WELL-KNOWN/OPENID-CONFIGURATION/", OpenIddictServerEndpointType.Configuration)]
    [InlineData("https://localhost:443/.well-known/openid-configuration", OpenIddictServerEndpointType.Configuration)]
    [InlineData("HTTPS://LOCALHOST:443/.WELL-KNOWN/OPENID-CONFIGURATION", OpenIddictServerEndpointType.Configuration)]
    [InlineData("https://localhost:443/.well-known/openid-configuration/", OpenIddictServerEndpointType.Configuration)]
    [InlineData("HTTPS://LOCALHOST:443/.WELL-KNOWN/OPENID-CONFIGURATION/", OpenIddictServerEndpointType.Configuration)]
    [InlineData("https://fabrikam.com/.well-known/openid-configuration", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/.WELL-KNOWN/OPENID-CONFIGURATION", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/.well-known/openid-configuration/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/.WELL-KNOWN/OPENID-CONFIGURATION/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/.well-known/openid-configuration", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/.WELL-KNOWN/OPENID-CONFIGURATION", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/.well-known/openid-configuration/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/.WELL-KNOWN/OPENID-CONFIGURATION/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/device", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/DEVICE", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("https://localhost/connect/device/", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/DEVICE/", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("https://localhost:443/connect/device", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/DEVICE", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("https://localhost:443/connect/device/", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/DEVICE/", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("https://fabrikam.com/connect/device", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/DEVICE", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/device/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/DEVICE/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/device", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/DEVICE", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/device/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/DEVICE/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/endsession", OpenIddictServerEndpointType.EndSession)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/ENDSESSION", OpenIddictServerEndpointType.EndSession)]
    [InlineData("https://localhost/connect/endsession/", OpenIddictServerEndpointType.EndSession)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/ENDSESSION/", OpenIddictServerEndpointType.EndSession)]
    [InlineData("https://localhost:443/connect/endsession", OpenIddictServerEndpointType.EndSession)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/ENDSESSION", OpenIddictServerEndpointType.EndSession)]
    [InlineData("https://localhost:443/connect/endsession/", OpenIddictServerEndpointType.EndSession)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/ENDSESSION/", OpenIddictServerEndpointType.EndSession)]
    [InlineData("https://fabrikam.com/connect/endsession", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/ENDSESSION", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/endsession/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/ENDSESSION/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/endsession", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/ENDSESSION", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/endsession/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/ENDSESSION/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/verification", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/VERIFICATION", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("https://localhost/connect/verification/", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/VERIFICATION/", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("https://localhost:443/connect/verification", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/VERIFICATION", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("https://localhost:443/connect/verification/", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/VERIFICATION/", OpenIddictServerEndpointType.EndUserVerification)]
    [InlineData("https://fabrikam.com/connect/verification", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/VERIFICATION", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/verification/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/VERIFICATION/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/verification", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/VERIFICATION", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/verification/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/VERIFICATION/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/introspect", OpenIddictServerEndpointType.Introspection)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/INTROSPECT", OpenIddictServerEndpointType.Introspection)]
    [InlineData("https://localhost/connect/introspect/", OpenIddictServerEndpointType.Introspection)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/INTROSPECT/", OpenIddictServerEndpointType.Introspection)]
    [InlineData("https://localhost:443/connect/introspect", OpenIddictServerEndpointType.Introspection)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/INTROSPECT", OpenIddictServerEndpointType.Introspection)]
    [InlineData("https://localhost:443/connect/introspect/", OpenIddictServerEndpointType.Introspection)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/INTROSPECT/", OpenIddictServerEndpointType.Introspection)]
    [InlineData("https://fabrikam.com/connect/introspect", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/INTROSPECT", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/introspect/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/INTROSPECT/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/introspect", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/INTROSPECT", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/introspect/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/INTROSPECT/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/.well-known/jwks", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("HTTPS://LOCALHOST/.WELL-KNOWN/JWKS", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("https://localhost/.well-known/jwks/", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("HTTPS://LOCALHOST/.WELL-KNOWN/JWKS/", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("https://localhost:443/.well-known/jwks", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("HTTPS://LOCALHOST:443/.WELL-KNOWN/JWKS", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("https://localhost:443/.well-known/jwks/", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("HTTPS://LOCALHOST:443/.WELL-KNOWN/JWKS/", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("https://fabrikam.com/.well-known/jwks", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/.WELL-KNOWN/JWKS", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/.well-known/jwks/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/.WELL-KNOWN/JWKS/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/.well-known/jwks", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/.WELL-KNOWN/JWKS", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/.well-known/jwks/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/.WELL-KNOWN/JWKS/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/par", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/PAR", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("https://localhost/connect/par/", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/PAR/", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("https://localhost:443/connect/par", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/PAR", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("https://localhost:443/connect/par/", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/PAR/", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("https://fabrikam.com/connect/par", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/PAR", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/par/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/PAR/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/par", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/PAR", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/par/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/PAR/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/revoke", OpenIddictServerEndpointType.Revocation)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/REVOKE", OpenIddictServerEndpointType.Revocation)]
    [InlineData("https://localhost/connect/revoke/", OpenIddictServerEndpointType.Revocation)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/REVOKE/", OpenIddictServerEndpointType.Revocation)]
    [InlineData("https://localhost:443/connect/revoke", OpenIddictServerEndpointType.Revocation)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/REVOKE", OpenIddictServerEndpointType.Revocation)]
    [InlineData("https://localhost:443/connect/revoke/", OpenIddictServerEndpointType.Revocation)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/REVOKE/", OpenIddictServerEndpointType.Revocation)]
    [InlineData("https://fabrikam.com/connect/revoke", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/REVOKE", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/revoke/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/REVOKE/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/revoke", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/REVOKE", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/revoke/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/REVOKE/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/token", OpenIddictServerEndpointType.Token)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/TOKEN", OpenIddictServerEndpointType.Token)]
    [InlineData("https://localhost/connect/token/", OpenIddictServerEndpointType.Token)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/TOKEN/", OpenIddictServerEndpointType.Token)]
    [InlineData("https://localhost:443/connect/token", OpenIddictServerEndpointType.Token)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/TOKEN", OpenIddictServerEndpointType.Token)]
    [InlineData("https://localhost:443/connect/token/", OpenIddictServerEndpointType.Token)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/TOKEN/", OpenIddictServerEndpointType.Token)]
    [InlineData("https://fabrikam.com/connect/token", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/TOKEN", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/token/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/TOKEN/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/token", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/TOKEN", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/token/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/TOKEN/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost/connect/userinfo", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/USERINFO", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("https://localhost/connect/userinfo/", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("HTTPS://LOCALHOST/CONNECT/USERINFO/", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("https://localhost:443/connect/userinfo", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/USERINFO", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("https://localhost:443/connect/userinfo/", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("HTTPS://LOCALHOST:443/CONNECT/USERINFO/", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("https://fabrikam.com/connect/userinfo", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/USERINFO", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://fabrikam.com/connect/userinfo/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://FABRIKAM.COM/CONNECT/USERINFO/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/userinfo", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/USERINFO", OpenIddictServerEndpointType.Unknown)]
    [InlineData("https://localhost:8888/connect/userinfo/", OpenIddictServerEndpointType.Unknown)]
    [InlineData("HTTPS://LOCALHOST:8888/CONNECT/USERINFO/", OpenIddictServerEndpointType.Unknown)]
    public async Task ProcessRequest_MatchesCorrespondingAbsoluteEndpoint(string path, OpenIddictServerEndpointType type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.SetAuthorizationEndpointUris("https://localhost/connect/authorize")
                   .SetConfigurationEndpointUris("https://localhost/.well-known/openid-configuration")
                   .SetJsonWebKeySetEndpointUris("https://localhost/.well-known/jwks")
                   .SetDeviceAuthorizationEndpointUris("https://localhost/connect/device")
                   .SetIntrospectionEndpointUris("https://localhost/connect/introspect")
                   .SetEndSessionEndpointUris("https://localhost/connect/endsession")
                   .SetPushedAuthorizationEndpointUris("https://localhost/connect/par")
                   .SetRevocationEndpointUris("https://localhost/connect/revoke")
                   .SetTokenEndpointUris("https://localhost/connect/token")
                   .SetUserInfoEndpointUris("https://localhost/connect/userinfo")
                   .SetEndUserVerificationEndpointUris("https://localhost/connect/verification");

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<HandleEndUserVerificationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.Equal(type, context.EndpointType);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync(path, new OpenIddictRequest());
    }

    [Theory]
    [InlineData("/custom/connect/authorize", OpenIddictServerEndpointType.Authorization)]
    [InlineData("/custom/.well-known/openid-configuration", OpenIddictServerEndpointType.Configuration)]
    [InlineData("/custom/.well-known/jwks", OpenIddictServerEndpointType.JsonWebKeySet)]
    [InlineData("/custom/connect/device", OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData("/custom/connect/custom", OpenIddictServerEndpointType.Unknown)]
    [InlineData("/custom/connect/introspect", OpenIddictServerEndpointType.Introspection)]
    [InlineData("/custom/connect/endsession", OpenIddictServerEndpointType.EndSession)]
    [InlineData("/custom/connect/par", OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData("/custom/connect/revoke", OpenIddictServerEndpointType.Revocation)]
    [InlineData("/custom/connect/token", OpenIddictServerEndpointType.Token)]
    [InlineData("/custom/connect/userinfo", OpenIddictServerEndpointType.UserInfo)]
    [InlineData("/custom/connect/verification", OpenIddictServerEndpointType.EndUserVerification)]
    public async Task ProcessRequest_AllowsOverridingEndpoint(string uri, OpenIddictServerEndpointType type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<HandleEndUserVerificationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    // Act
                    context.EndpointType = type;

                    // Assert
                    Assert.Equal(type, context.EndpointType);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(InferEndpointType.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync(uri, new OpenIddictRequest());
    }

    [Fact]
    public async Task ProcessAuthentication_UnknownEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.EnableDegradedMode());
        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/authenticate", new OpenIddictRequest());
        });

        Assert.Equal(SR.GetResourceString(SR.ID0002), exception.Message);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetConfigurationEndpointUris("/authenticate");

            options.AddEventHandler<HandleConfigurationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.GetAsync("/authenticate");
        });

        Assert.Equal(SR.GetResourceString(SR.ID0002), exception.Message);
    }

    [Fact]
    public async Task ProcessAuthentication_MissingAccessTokenReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetUserInfoEndpointUris("/authenticate");

            options.AddEventHandler<HandleUserInfoRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest
        {
            AccessToken = null
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidAccessTokenReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetUserInfoEndpointUris("/authenticate");

            options.AddEventHandler<HandleUserInfoRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest
        {
            AccessToken = "38323A4B-6CB2-41B8-B457-1951987CB383"
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_ValidAccessTokenReturnsExpectedIdentity()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetUserInfoEndpointUris("/authenticate");

            options.AddEventHandler<HandleUserInfoRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("access_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.AccessToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.AccessToken)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest
        {
            AccessToken = "access_token"
        });

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_MissingIdTokenHintReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetEndSessionEndpointUris("/authenticate");

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest
        {
            IdTokenHint = null
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidIdTokenHintReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetEndSessionEndpointUris("/authenticate");

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest
        {
            IdTokenHint = "38323A4B-6CB2-41B8-B457-1951987CB383"
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_ValidIdTokenHintReturnsExpectedIdentity()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetEndSessionEndpointUris("/authenticate");

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("id_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.IdentityToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.IdentityToken)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest
        {
            IdTokenHint = "id_token"
        });

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_MissingAuthorizationCodeReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/authenticate");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = null,
            GrantType = GrantTypes.AuthorizationCode
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidAuthorizationCodeReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/authenticate");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = "38323A4B-6CB2-41B8-B457-1951987CB383",
            GrantType = GrantTypes.AuthorizationCode
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_ValidAuthorizationCodeReturnsExpectedIdentity()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/authenticate");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("authorization_code", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.AuthorizationCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                        .SetClaim(Claims.Subject, "Bob le Magnifique")
                        .SetPresenters("Fabrikam");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = "authorization_code",
            GrantType = GrantTypes.AuthorizationCode
        });

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response[Claims.Subject]);
    }

    [Theory]
    [InlineData("http://www.fabrikam.com/", new[] { "http://www.fabrikam.com", "http://www.fabrikam.com/" })]
    [InlineData("http://www.fabrikam.com/issuer", new[] { "http://www.fabrikam.com/issuer" })]
    [InlineData("http://www.fabrikam.com/issuer/", new[] { "http://www.fabrikam.com/issuer/" })]
    public async Task ProcessAuthentication_ValidAudiencesAreAttachedToClientAssertionValidationContext(string issuer, string[] audiences)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetIssuer(issuer);
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Single(context.ValidTokenTypes);
                    Assert.Contains(TokenTypeIdentifiers.Private.ClientAssertion, context.ValidTokenTypes);

                    Assert.Equal(audiences.Length, context.ValidAudiences.Count);
                    foreach (var audience in audiences)
                    {
                        Assert.Contains(audience, context.ValidAudiences);
                    }

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetAudiences(issuer)
                        .SetClaim(Claims.Subject, "Fabrikam")
                        .SetClaim(Claims.Issuer, "Fabrikam")
                        .SetExpirationDate(TimeProvider.System.GetUtcNow() + TimeSpan.FromHours(1))
                        .SetTokenType(TokenTypeIdentifiers.Private.ClientAssertion);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientAssertion = "2YotnFZFEjr1zCsicMWpAA",
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientId = "Fabrikam",
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessAuthentication_MissingClientIdInDeviceRequestCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.AcceptAnonymousClients = false);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/device", new OpenIddictRequest
        {
            ClientId = null
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2029(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2029), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidClientIdInDeviceRequestCausesAnError()
    {
        // Arrange
        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(value: null);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/device", new OpenIddictRequest
        {
            ClientId = "Fabrikam"
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessAuthentication_MissingClientIdInIntrospectionRequestCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.AcceptAnonymousClients = false);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/introspect", new OpenIddictRequest
        {
            Token = "2YotnFZFEjr1zCsicMWpAA"
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2029(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2029), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidClientIdInIntrospectionRequestCausesAnError()
    {
        // Arrange
        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(value: null);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/introspect", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
            Token = "2YotnFZFEjr1zCsicMWpAA"
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessAuthentication_MissingClientIdInRevocationRequestCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.AcceptAnonymousClients = false);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/revoke", new OpenIddictRequest
        {
            Token = "SlAV32hkKG",
            TokenTypeHint = TokenTypeHints.RefreshToken
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2029(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2029), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidClientIdInRevocationRequestCausesAnError()
    {
        // Arrange
        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(value: null);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/revoke", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
            Token = "2YotnFZFEjr1zCsicMWpAA"
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessAuthentication_MissingClientIdInTokenRequestCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.AcceptAnonymousClients = false);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = null,
            Code = "SplxlOBeZQQYbYS6WxSbIA",
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2029(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2029), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidClientIdInTokenRequestCausesAnError()
    {
        // Arrange
        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(value: null);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_ClientSecretCannotBeUsedByPublicClients(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2053(Parameters.ClientSecret), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2053), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.Once());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_ClientAssertionCannotBeUsedByPublicClients(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("2YotnFZFEjr1zCsicMWpAA", context.Token);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.ClientAssertion)
                        .SetClaim(Claims.Issuer, "Fabrikam")
                        .SetClaim(Claims.Subject, "Fabrikam")
                        .SetClaim(Claims.Audience, "http://localhost/")
                        .SetClaim(Claims.ExpiresAt, 4099766400);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientAssertion = "2YotnFZFEjr1zCsicMWpAA",
                ClientAssertionType = ClientAssertionTypes.JwtBearer,
                ClientId = "Fabrikam",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientAssertion = "2YotnFZFEjr1zCsicMWpAA",
                ClientAssertionType = ClientAssertionTypes.JwtBearer,
                ClientId = "Fabrikam"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientAssertion = "2YotnFZFEjr1zCsicMWpAA",
                ClientAssertionType = ClientAssertionTypes.JwtBearer,
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientAssertion = "2YotnFZFEjr1zCsicMWpAA",
                ClientAssertionType = ClientAssertionTypes.JwtBearer,
                ClientId = "Fabrikam",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientAssertion = "2YotnFZFEjr1zCsicMWpAA",
                ClientAssertionType = ClientAssertionTypes.JwtBearer,
                ClientId = "Fabrikam",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.FormatID2053(Parameters.ClientAssertion), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2053), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.Once());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_RequestIsRejectedWhenClientSecretIsInvalid(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.ValidateClientSecretAsync(application, "7Fjfp0ZBr1KtDRbnfVdmIw", It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2055), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2055), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.ValidateClientSecretAsync(application, "7Fjfp0ZBr1KtDRbnfVdmIw", It.IsAny<CancellationToken>()), Times.Once());
    }

#if NET
    [Theory]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_SelfSignedClientCertificateIsRejectedWhenBaseChainPolicyIsNullWithUnknownClient(OpenIddictServerEndpointType type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.AcceptAnonymousClients();

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = X509Certificate2.CreateFromPem($"""
                        -----BEGIN CERTIFICATE-----
                        MIIC8jCCAdqgAwIBAgIIYfcknj8KXN0wDQYJKoZIhvcNAQELBQAwIjEgMB4GA1UE
                        AxMXU2VsZi1zaWduZWQgY2VydGlmaWNhdGUwIBcNMjYwMjAxMTc1MjI2WhgPMjEy
                        NjAyMDExNzUyMjZaMCIxIDAeBgNVBAMTF1NlbGYtc2lnbmVkIGNlcnRpZmljYXRl
                        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA45uKd5cdlLmEBGLDEB75
                        o9e3/kMmQjVhhMeBsy4m2t7zw5jZo7OPcahXiXZHttom9tJm7BWPWvYx7p0N9+ss
                        h/E5lzKyV7ZXg+mM+KeECtVhiy+82BuIPelCshrpaV3lIg93y47FYLIWXxdggjt6
                        6VUaxzlTeo+IpuMz8IssL7VpJnjCT5NmqPNVkv1VR1uuetVqP7546ZFw31RiGl/0
                        I1uUlb7SwLwhLUK1iyLmGNA3VDB0m0DvLmlIEY3ZE5zxQp/Rxq6DfjbXm2LWJyu6
                        NO7k7JixXOorEl+6HdJZHTWNFK5jCo2ZZAwWn+uUuzgmLILPJFLDVutXjuEZpsym
                        uQIDAQABoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUH
                        AwIwDQYJKoZIhvcNAQELBQADggEBAGHH3f/bkfViTvPE7yXJkB0bs88mYxajluMA
                        hgihEN5joPT6zHxMLBND2sitIozCMeeaj0rg+OaT/zDBgOLup/BM92UaPpYcgDCy
                        3tHqZLOOJOR4aYnHhIQUnx+NRtKEM4q/hL/xLHeliKmV7TQXISEZlTbb0gOU7TFp
                        nJlP60Vo9F/WD6xcKNxBgV5aB/+2FjiTTw2pF0VUmvcZdQAN5ysfrmKNXbvv1oCp
                        AohiwRiPrwe3mJ8iCqzEY/qQqImEiIT8WC2Fty+UYyBwfXMObi1AO++QkaMUbUJl
                        0aBuRoD85FLotjHIHXkFHERjOolheYdKt5nrGCCz/PmXBfsSCTo=
                        -----END CERTIFICATE-----
                        """);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2205), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2205), response.ErrorUri);
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_SelfSignedClientCertificateIsRejectedWhenInvalidWithUnknownClient(OpenIddictServerEndpointType type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.AcceptAnonymousClients();

            options.Configure(options => options.SelfSignedTlsClientAuthenticationPolicy = new X509ChainPolicy
            {
                ApplicationPolicy = { new Oid("1.3.6.1.4.1.99999.1.1") }
            });

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = X509Certificate2.CreateFromPem($"""
                        -----BEGIN CERTIFICATE-----
                        MIIC8jCCAdqgAwIBAgIIYfcknj8KXN0wDQYJKoZIhvcNAQELBQAwIjEgMB4GA1UE
                        AxMXU2VsZi1zaWduZWQgY2VydGlmaWNhdGUwIBcNMjYwMjAxMTc1MjI2WhgPMjEy
                        NjAyMDExNzUyMjZaMCIxIDAeBgNVBAMTF1NlbGYtc2lnbmVkIGNlcnRpZmljYXRl
                        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA45uKd5cdlLmEBGLDEB75
                        o9e3/kMmQjVhhMeBsy4m2t7zw5jZo7OPcahXiXZHttom9tJm7BWPWvYx7p0N9+ss
                        h/E5lzKyV7ZXg+mM+KeECtVhiy+82BuIPelCshrpaV3lIg93y47FYLIWXxdggjt6
                        6VUaxzlTeo+IpuMz8IssL7VpJnjCT5NmqPNVkv1VR1uuetVqP7546ZFw31RiGl/0
                        I1uUlb7SwLwhLUK1iyLmGNA3VDB0m0DvLmlIEY3ZE5zxQp/Rxq6DfjbXm2LWJyu6
                        NO7k7JixXOorEl+6HdJZHTWNFK5jCo2ZZAwWn+uUuzgmLILPJFLDVutXjuEZpsym
                        uQIDAQABoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUH
                        AwIwDQYJKoZIhvcNAQELBQADggEBAGHH3f/bkfViTvPE7yXJkB0bs88mYxajluMA
                        hgihEN5joPT6zHxMLBND2sitIozCMeeaj0rg+OaT/zDBgOLup/BM92UaPpYcgDCy
                        3tHqZLOOJOR4aYnHhIQUnx+NRtKEM4q/hL/xLHeliKmV7TQXISEZlTbb0gOU7TFp
                        nJlP60Vo9F/WD6xcKNxBgV5aB/+2FjiTTw2pF0VUmvcZdQAN5ysfrmKNXbvv1oCp
                        AohiwRiPrwe3mJ8iCqzEY/qQqImEiIT8WC2Fty+UYyBwfXMObi1AO++QkaMUbUJl
                        0aBuRoD85FLotjHIHXkFHERjOolheYdKt5nrGCCz/PmXBfsSCTo=
                        -----END CERTIFICATE-----
                        """);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2197), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2197), response.ErrorUri);
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_SelfSignedClientCertificateIsRejectedWhenApplicationChainPolicyIsNull(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.GetSelfSignedTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(value: null);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.ClientAuthenticationMethods.Add(ClientAuthenticationMethods.SelfSignedTlsClientAuth));
            options.Configure(options => options.SelfSignedTlsClientAuthenticationPolicy = new X509ChainPolicy());

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = X509Certificate2.CreateFromPem($"""
                        -----BEGIN CERTIFICATE-----
                        MIIC8jCCAdqgAwIBAgIIYfcknj8KXN0wDQYJKoZIhvcNAQELBQAwIjEgMB4GA1UE
                        AxMXU2VsZi1zaWduZWQgY2VydGlmaWNhdGUwIBcNMjYwMjAxMTc1MjI2WhgPMjEy
                        NjAyMDExNzUyMjZaMCIxIDAeBgNVBAMTF1NlbGYtc2lnbmVkIGNlcnRpZmljYXRl
                        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA45uKd5cdlLmEBGLDEB75
                        o9e3/kMmQjVhhMeBsy4m2t7zw5jZo7OPcahXiXZHttom9tJm7BWPWvYx7p0N9+ss
                        h/E5lzKyV7ZXg+mM+KeECtVhiy+82BuIPelCshrpaV3lIg93y47FYLIWXxdggjt6
                        6VUaxzlTeo+IpuMz8IssL7VpJnjCT5NmqPNVkv1VR1uuetVqP7546ZFw31RiGl/0
                        I1uUlb7SwLwhLUK1iyLmGNA3VDB0m0DvLmlIEY3ZE5zxQp/Rxq6DfjbXm2LWJyu6
                        NO7k7JixXOorEl+6HdJZHTWNFK5jCo2ZZAwWn+uUuzgmLILPJFLDVutXjuEZpsym
                        uQIDAQABoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUH
                        AwIwDQYJKoZIhvcNAQELBQADggEBAGHH3f/bkfViTvPE7yXJkB0bs88mYxajluMA
                        hgihEN5joPT6zHxMLBND2sitIozCMeeaj0rg+OaT/zDBgOLup/BM92UaPpYcgDCy
                        3tHqZLOOJOR4aYnHhIQUnx+NRtKEM4q/hL/xLHeliKmV7TQXISEZlTbb0gOU7TFp
                        nJlP60Vo9F/WD6xcKNxBgV5aB/+2FjiTTw2pF0VUmvcZdQAN5ysfrmKNXbvv1oCp
                        AohiwRiPrwe3mJ8iCqzEY/qQqImEiIT8WC2Fty+UYyBwfXMObi1AO++QkaMUbUJl
                        0aBuRoD85FLotjHIHXkFHERjOolheYdKt5nrGCCz/PmXBfsSCTo=
                        -----END CERTIFICATE-----
                        """);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2197), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2197), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.GetSelfSignedTlsClientAuthenticationPolicyAsync(application,
            It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()), Times.Once());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_SelfSignedClientCertificateIsRejectedWhenInvalid(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();
        var policy = new X509ChainPolicy();
        var certificate = X509Certificate2.CreateFromPem($"""
            -----BEGIN CERTIFICATE-----
            MIIC8jCCAdqgAwIBAgIIYfcknj8KXN0wDQYJKoZIhvcNAQELBQAwIjEgMB4GA1UE
            AxMXU2VsZi1zaWduZWQgY2VydGlmaWNhdGUwIBcNMjYwMjAxMTc1MjI2WhgPMjEy
            NjAyMDExNzUyMjZaMCIxIDAeBgNVBAMTF1NlbGYtc2lnbmVkIGNlcnRpZmljYXRl
            MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA45uKd5cdlLmEBGLDEB75
            o9e3/kMmQjVhhMeBsy4m2t7zw5jZo7OPcahXiXZHttom9tJm7BWPWvYx7p0N9+ss
            h/E5lzKyV7ZXg+mM+KeECtVhiy+82BuIPelCshrpaV3lIg93y47FYLIWXxdggjt6
            6VUaxzlTeo+IpuMz8IssL7VpJnjCT5NmqPNVkv1VR1uuetVqP7546ZFw31RiGl/0
            I1uUlb7SwLwhLUK1iyLmGNA3VDB0m0DvLmlIEY3ZE5zxQp/Rxq6DfjbXm2LWJyu6
            NO7k7JixXOorEl+6HdJZHTWNFK5jCo2ZZAwWn+uUuzgmLILPJFLDVutXjuEZpsym
            uQIDAQABoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUH
            AwIwDQYJKoZIhvcNAQELBQADggEBAGHH3f/bkfViTvPE7yXJkB0bs88mYxajluMA
            hgihEN5joPT6zHxMLBND2sitIozCMeeaj0rg+OaT/zDBgOLup/BM92UaPpYcgDCy
            3tHqZLOOJOR4aYnHhIQUnx+NRtKEM4q/hL/xLHeliKmV7TQXISEZlTbb0gOU7TFp
            nJlP60Vo9F/WD6xcKNxBgV5aB/+2FjiTTw2pF0VUmvcZdQAN5ysfrmKNXbvv1oCp
            AohiwRiPrwe3mJ8iCqzEY/qQqImEiIT8WC2Fty+UYyBwfXMObi1AO++QkaMUbUJl
            0aBuRoD85FLotjHIHXkFHERjOolheYdKt5nrGCCz/PmXBfsSCTo=
            -----END CERTIFICATE-----
            """);

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.GetSelfSignedTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(policy);

            mock.Setup(manager => manager.ValidateSelfSignedTlsClientCertificateAsync(application, certificate, policy, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.ClientAuthenticationMethods.Add(ClientAuthenticationMethods.SelfSignedTlsClientAuth));
            options.Configure(options => options.SelfSignedTlsClientAuthenticationPolicy = new X509ChainPolicy());

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = certificate;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2197), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2197), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.GetSelfSignedTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()), Times.Once());
        Mock.Get(manager).Verify(manager => manager.ValidateSelfSignedTlsClientCertificateAsync(application, certificate,
            It.Is<X509ChainPolicy>(policy => policy.CustomTrustStore.Count == 0 && policy.ExtraStore.Count == 0), It.IsAny<CancellationToken>()), Times.Once());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_SelfSignedClientCertificatePolicyIsAmendedToAllowDynamicCertificatesForPublicClients(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();
        var policy = new X509ChainPolicy();
        var certificate = X509Certificate2.CreateFromPem($"""
            -----BEGIN CERTIFICATE-----
            MIIC8jCCAdqgAwIBAgIIYfcknj8KXN0wDQYJKoZIhvcNAQELBQAwIjEgMB4GA1UE
            AxMXU2VsZi1zaWduZWQgY2VydGlmaWNhdGUwIBcNMjYwMjAxMTc1MjI2WhgPMjEy
            NjAyMDExNzUyMjZaMCIxIDAeBgNVBAMTF1NlbGYtc2lnbmVkIGNlcnRpZmljYXRl
            MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA45uKd5cdlLmEBGLDEB75
            o9e3/kMmQjVhhMeBsy4m2t7zw5jZo7OPcahXiXZHttom9tJm7BWPWvYx7p0N9+ss
            h/E5lzKyV7ZXg+mM+KeECtVhiy+82BuIPelCshrpaV3lIg93y47FYLIWXxdggjt6
            6VUaxzlTeo+IpuMz8IssL7VpJnjCT5NmqPNVkv1VR1uuetVqP7546ZFw31RiGl/0
            I1uUlb7SwLwhLUK1iyLmGNA3VDB0m0DvLmlIEY3ZE5zxQp/Rxq6DfjbXm2LWJyu6
            NO7k7JixXOorEl+6HdJZHTWNFK5jCo2ZZAwWn+uUuzgmLILPJFLDVutXjuEZpsym
            uQIDAQABoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUH
            AwIwDQYJKoZIhvcNAQELBQADggEBAGHH3f/bkfViTvPE7yXJkB0bs88mYxajluMA
            hgihEN5joPT6zHxMLBND2sitIozCMeeaj0rg+OaT/zDBgOLup/BM92UaPpYcgDCy
            3tHqZLOOJOR4aYnHhIQUnx+NRtKEM4q/hL/xLHeliKmV7TQXISEZlTbb0gOU7TFp
            nJlP60Vo9F/WD6xcKNxBgV5aB/+2FjiTTw2pF0VUmvcZdQAN5ysfrmKNXbvv1oCp
            AohiwRiPrwe3mJ8iCqzEY/qQqImEiIT8WC2Fty+UYyBwfXMObi1AO++QkaMUbUJl
            0aBuRoD85FLotjHIHXkFHERjOolheYdKt5nrGCCz/PmXBfsSCTo=
            -----END CERTIFICATE-----
            """);

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.GetSelfSignedTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(policy);

            mock.Setup(manager => manager.ValidateSelfSignedTlsClientCertificateAsync(application, certificate, policy, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.ClientAuthenticationMethods.Add(ClientAuthenticationMethods.SelfSignedTlsClientAuth));
            options.Configure(options => options.SelfSignedTlsClientAuthenticationPolicy = new X509ChainPolicy());

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = certificate;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2197), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2197), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.GetSelfSignedTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()), Times.Once());
        Mock.Get(manager).Verify(manager => manager.ValidateSelfSignedTlsClientCertificateAsync(application, certificate,
            It.Is<X509ChainPolicy>(policy => policy.CustomTrustStore.Contains(certificate)), It.IsAny<CancellationToken>()), Times.Once());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_PkiClientCertificateIsRejectedWhenApplicationChainPolicyIsNull(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.GetPublicKeyInfrastructureTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(value: null);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.ClientAuthenticationMethods.Add(ClientAuthenticationMethods.TlsClientAuth));
            options.Configure(options => options.PublicKeyInfrastructureTlsClientAuthenticationPolicy = new X509ChainPolicy());

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = X509Certificate2.CreateFromPem($"""
                        -----BEGIN CERTIFICATE-----
                        MIIEejCCAmKgAwIBAgIQTmWjGbWFVbvtnm57bOVMZDANBgkqhkiG9w0BAQsFADAa
                        MRgwFgYDVQQDEw9JbnRlcm1lZGlhdGUgQ0EwIBcNMjYwMjAxMDMwNTIwWhgPMjEy
                        NjAyMDIwMzA1MjBaMBoxGDAWBgNVBAMTD0VuZCBjZXJ0aWZpY2F0ZTCCASIwDQYJ
                        KoZIhvcNAQEBBQADggEPADCCAQoCggEBAJZ++ilBjvvOBIkZehV2T5dIDTpggJPV
                        s+6/R2/6zMa0ykzEqaIbuvhhCaY0tDzebTYqUu9omlZkvx4jhxyA44lhwJsElqMx
                        ANxsfSNUucSiJdOWXaVCQs8hLWn9ATfflE+qJNFx8zZq4nqmfkj8DMQwsej3+Ilo
                        +FwdV1/2gyifMR0TOb/iZsgh+d386B4hIK94REZbyZ4Diod13VkDPY7I9LD8hBy7
                        8jU5SflnHdFmG4I1IQmZcSGWfrCl0PIFymHkooeXwUm5sBebZl970908DYNB95g6
                        Fj4wBxNdrhm8Ty4DHZSikOyt/kmbrdcc8OEVYSFlaSF7QDw6X73pEYUCAwEAAaOB
                        uTCBtjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAK
                        BggrBgEFBQcDAjAdBgNVHQ4EFgQU/b5TO/v+uy1JhF2wYpYNrTBQwqgwSQYDVR0j
                        BEIwQIAUQG7qZEGkePGiBl7n9npI/BZ1MN6hFqQUMBIxEDAOBgNVBAMTB1Jvb3Qg
                        Q0GCEEZVlMw4Ppnm5GIPGl2I1nwwFAYDVR0RBA0wC4IJbG9jYWxob3N0MA0GCSqG
                        SIb3DQEBCwUAA4ICAQB/GDA+YullFclspzw/9d3jFgorKJdISB1BKZyWD5tuQ5fP
                        WX4MOsgnjylbK8wGfG1wW2NJfKc/lWYzoxWtQDDCq9kVgUvd4JBlqR3w6reowDeE
                        jn/KGsArtjMMv0xvVnP8Wux2GLL2RYRUq6EpcQycN9/uoVyp+JRnxT6vK0y4QzYH
                        G7C6z/JfoAp7UnS61Be9VlcW1I2H5WiHuzuMG4IrMPdTGJDftSJYfXaBMzAnXdSY
                        4BP80LsPbj1Jfuz+7tvrIO3gPmBJEprN1g0dKbcWPMRA867xLkQIQTiSnrVFADvr
                        UxO2G8KX/Yn7n5c68MfEHhFi9ndeijQfe7awG0aQjWX/XbaPpbaOAXxcozpzPIT/
                        UlciCDCofpr62BdOWJJ6XQLyx5lRg9XcB6TwRsvx9zRW434iGBmGdLMlqHVN7I2v
                        /kKNWEzOOa4hphG9OCyg3ZOcArCslUiwwfUGe8cOMKf8O63+NY6UUyU5S50EzsdN
                        5nAK3WkMijGiMbReB/5oCLbU/B9hgEghKcbd3X2QY21MBg+GCB1z9aPduKtleAQm
                        WExEzLEnb3Kwfr5+O84J3DXisQLG8CO3T9c9uz4Tp95LIdUD4v386dGO/nYnHcZ8
                        8Fpjqr/MfTyPgOnMusa3yKlAMypPRmtkhkxOk4olCaT6WDRQtoKk/RisREU8nw==
                        -----END CERTIFICATE-----
                        """);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2197), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2197), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.GetPublicKeyInfrastructureTlsClientAuthenticationPolicyAsync(application,
            It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()), Times.Once());
    }

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_PkiClientCertificateIsRejectedWhenInvalid(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();
        var policy = new X509ChainPolicy();
        var certificate = X509Certificate2.CreateFromPem($"""
            -----BEGIN CERTIFICATE-----
            MIIEejCCAmKgAwIBAgIQTmWjGbWFVbvtnm57bOVMZDANBgkqhkiG9w0BAQsFADAa
            MRgwFgYDVQQDEw9JbnRlcm1lZGlhdGUgQ0EwIBcNMjYwMjAxMDMwNTIwWhgPMjEy
            NjAyMDIwMzA1MjBaMBoxGDAWBgNVBAMTD0VuZCBjZXJ0aWZpY2F0ZTCCASIwDQYJ
            KoZIhvcNAQEBBQADggEPADCCAQoCggEBAJZ++ilBjvvOBIkZehV2T5dIDTpggJPV
            s+6/R2/6zMa0ykzEqaIbuvhhCaY0tDzebTYqUu9omlZkvx4jhxyA44lhwJsElqMx
            ANxsfSNUucSiJdOWXaVCQs8hLWn9ATfflE+qJNFx8zZq4nqmfkj8DMQwsej3+Ilo
            +FwdV1/2gyifMR0TOb/iZsgh+d386B4hIK94REZbyZ4Diod13VkDPY7I9LD8hBy7
            8jU5SflnHdFmG4I1IQmZcSGWfrCl0PIFymHkooeXwUm5sBebZl970908DYNB95g6
            Fj4wBxNdrhm8Ty4DHZSikOyt/kmbrdcc8OEVYSFlaSF7QDw6X73pEYUCAwEAAaOB
            uTCBtjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAK
            BggrBgEFBQcDAjAdBgNVHQ4EFgQU/b5TO/v+uy1JhF2wYpYNrTBQwqgwSQYDVR0j
            BEIwQIAUQG7qZEGkePGiBl7n9npI/BZ1MN6hFqQUMBIxEDAOBgNVBAMTB1Jvb3Qg
            Q0GCEEZVlMw4Ppnm5GIPGl2I1nwwFAYDVR0RBA0wC4IJbG9jYWxob3N0MA0GCSqG
            SIb3DQEBCwUAA4ICAQB/GDA+YullFclspzw/9d3jFgorKJdISB1BKZyWD5tuQ5fP
            WX4MOsgnjylbK8wGfG1wW2NJfKc/lWYzoxWtQDDCq9kVgUvd4JBlqR3w6reowDeE
            jn/KGsArtjMMv0xvVnP8Wux2GLL2RYRUq6EpcQycN9/uoVyp+JRnxT6vK0y4QzYH
            G7C6z/JfoAp7UnS61Be9VlcW1I2H5WiHuzuMG4IrMPdTGJDftSJYfXaBMzAnXdSY
            4BP80LsPbj1Jfuz+7tvrIO3gPmBJEprN1g0dKbcWPMRA867xLkQIQTiSnrVFADvr
            UxO2G8KX/Yn7n5c68MfEHhFi9ndeijQfe7awG0aQjWX/XbaPpbaOAXxcozpzPIT/
            UlciCDCofpr62BdOWJJ6XQLyx5lRg9XcB6TwRsvx9zRW434iGBmGdLMlqHVN7I2v
            /kKNWEzOOa4hphG9OCyg3ZOcArCslUiwwfUGe8cOMKf8O63+NY6UUyU5S50EzsdN
            5nAK3WkMijGiMbReB/5oCLbU/B9hgEghKcbd3X2QY21MBg+GCB1z9aPduKtleAQm
            WExEzLEnb3Kwfr5+O84J3DXisQLG8CO3T9c9uz4Tp95LIdUD4v386dGO/nYnHcZ8
            8Fpjqr/MfTyPgOnMusa3yKlAMypPRmtkhkxOk4olCaT6WDRQtoKk/RisREU8nw==
            -----END CERTIFICATE-----
            """);

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.GetPublicKeyInfrastructureTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(policy);

            mock.Setup(manager => manager.ValidatePublicKeyInfrastructureTlsClientCertificateAsync(application, certificate, policy, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Configure(options => options.ClientAuthenticationMethods.Add(ClientAuthenticationMethods.TlsClientAuth));
            options.Configure(options => options.PublicKeyInfrastructureTlsClientAuthenticationPolicy = new X509ChainPolicy());

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.RemoteCertificate = certificate;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateClientType.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2197), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2197), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.GetPublicKeyInfrastructureTlsClientAuthenticationPolicyAsync(application, It.IsAny<X509ChainPolicy>(), It.IsAny<CancellationToken>()), Times.Once());
        Mock.Get(manager).Verify(manager => manager.ValidatePublicKeyInfrastructureTlsClientCertificateAsync(application,
            certificate, policy, It.IsAny<CancellationToken>()), Times.Once());
    }
#endif

    [Theory]
    [InlineData(OpenIddictServerEndpointType.DeviceAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Introspection)]
    [InlineData(OpenIddictServerEndpointType.PushedAuthorization)]
    [InlineData(OpenIddictServerEndpointType.Revocation)]
    [InlineData(OpenIddictServerEndpointType.Token)]
    public async Task ProcessAuthentication_ClientAuthenticationIsRequiredForNonPublicClients(OpenIddictServerEndpointType type)
    {
        // Arrange
        var application = new OpenIddictApplication();

        var manager = CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = type switch
        {
            OpenIddictServerEndpointType.Introspection => await client.PostAsync("/connect/introspect", new OpenIddictRequest
            {
                ClientAssertion = null,
                ClientAssertionType = null,
                ClientId = "Fabrikam",
                ClientSecret = null,
                Token = "2YotnFZFEjr1zCsicMWpAA"
            }),

            OpenIddictServerEndpointType.DeviceAuthorization => await client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientAssertion = null,
                ClientAssertionType = null,
                ClientId = "Fabrikam",
                ClientSecret = null
            }),

            OpenIddictServerEndpointType.PushedAuthorization => await client.PostAsync("/connect/par", new OpenIddictRequest
            {
                ClientAssertion = null,
                ClientAssertionType = null,
                ClientId = "Fabrikam",
                ClientSecret = null,
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            }),

            OpenIddictServerEndpointType.Revocation => await client.PostAsync("/connect/revoke", new OpenIddictRequest
            {
                ClientAssertion = null,
                ClientAssertionType = null,
                ClientId = "Fabrikam",
                ClientSecret = null,
                Token = "SlAV32hkKG",
                TokenTypeHint = TokenTypeHints.RefreshToken
            }),

            OpenIddictServerEndpointType.Token => await client.PostAsync("/connect/token", new OpenIddictRequest
            {
                ClientAssertion = null,
                ClientAssertionType = null,
                ClientId = "Fabrikam",
                ClientSecret = null,
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            }),

            _ => throw new NotSupportedException()
        };

        // Assert
        Assert.Equal(Errors.InvalidClient, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2198), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2198), response.ErrorUri);

        Mock.Get(manager).Verify(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessAuthentication_RequestTokenPrincipalIsNotPopulatedWhenRequestTokenIsMissing()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetAuthorizationEndpointUris("/authenticate");

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.Null(context.RequestTokenPrincipal);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MaxValue);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Nonce = "n-0S6_WzA2Mj",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = ResponseTypes.Code,
            Scope = Scopes.OpenId
        });
    }

    [Fact]
    public async Task ProcessAuthentication_RequestTokenPrincipalIsNotPopulatedWhenRequestTokenIsInvalid()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetAuthorizationEndpointUris("/authenticate");

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.Null(context.RequestTokenPrincipal);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MaxValue);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RequestUri = RequestUris.Prefixes.Generic + "request_token"
        });
    }

    [Fact]
    public async Task ProcessAuthentication_RequestTokenPrincipalIsPopulatedWhenRequestTokenTypeIsInvalid()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetAuthorizationEndpointUris("/authenticate");

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("request_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.RequestToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.RequestToken)
                        .SetClaim(Claims.Private.RequestTokenType, RequestTokenTypes.Private.CachedEndSessionRequest);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.NotNull(context.RequestTokenPrincipal);
                    Assert.NotNull(context.RequestTokenPrincipal.GetClaim(Claims.Private.RequestParameters));

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MaxValue);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RequestUri = RequestUris.Prefixes.Generic + "request_token"
        });
    }

    [Fact]
    public async Task ProcessAuthentication_RequestTokenPrincipalIsPopulatedWhenRequestTokenIsValid()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetAuthorizationEndpointUris("/authenticate");

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("request_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.RequestToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.RequestToken)
                        .SetClaim(Claims.Private.RequestTokenType, RequestTokenTypes.Private.PushedAuthorizationRequest)
                        .SetClaim(Claims.Private.RequestParameters, "{}");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.NotNull(context.RequestTokenPrincipal);
                    Assert.NotNull(context.RequestTokenPrincipal.GetClaim(Claims.Private.RequestParameters));

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateRequestTokenType.Descriptor.Order + 1);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RequestUri = RequestUris.Prefixes.Generic + "request_token"
        });
    }

    [Fact]
    public async Task ProcessAuthentication_IdentityTokenPrincipalIsPopulatedWhenRequestTokenIsUsedWithIdTokenHint()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetAuthorizationEndpointUris("/authenticate");

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    if (context.ValidTokenTypes.Contains(TokenTypeIdentifiers.Private.RequestToken))
                    {
                        Assert.Equal("request_token", context.Token);
                        Assert.Equal([TokenTypeIdentifiers.Private.RequestToken], context.ValidTokenTypes, StringComparer.Ordinal);

                        context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                            .SetTokenType(TokenTypeIdentifiers.Private.RequestToken)
                            .SetClaim(Claims.Private.RequestTokenType, RequestTokenTypes.Private.PushedAuthorizationRequest)
                            .SetClaim(Claims.Private.RequestParameters, new JsonObject
                            {
                                ["client_id"] = "Fabrikam",
                                ["id_token_hint"] = "id_token",
                                ["redirect_uri"] = "http://www.fabrikam.com/path",
                                ["response_type"] = ResponseTypes.Code,
                                ["scope"] = Scopes.OpenId
                            });

                        return ValueTask.CompletedTask;
                    }

                    if (context.ValidTokenTypes.Contains(TokenTypeIdentifiers.IdentityToken))
                    {
                        Assert.Equal("id_token", context.Token);
                        Assert.Equal([TokenTypeIdentifiers.IdentityToken], context.ValidTokenTypes, StringComparer.Ordinal);

                        context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                            .SetTokenType(TokenTypeIdentifiers.IdentityToken)
                            .SetClaim(Claims.Subject, "Bob le Magnifique")
                            .SetAudiences("Fabrikam");

                        return ValueTask.CompletedTask;
                    }

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessAuthenticationContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    // Assert
                    Assert.NotNull(context.IdentityTokenPrincipal);
                    Assert.Equal("Bob le Magnifique", context.IdentityTokenPrincipal.GetClaim(Claims.Subject));

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityToken.Descriptor.Order + 1);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RequestUri = RequestUris.Prefixes.Generic + "request_token"
        });

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_MissingRefreshTokenReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/authenticate");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = null
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_InvalidRefreshTokenReturnsNull()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/authenticate");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "38323A4B-6CB2-41B8-B457-1951987CB383"
        });

        // Assert
        Assert.Null((string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessAuthentication_ValidRefreshTokenReturnsExpectedIdentity()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/authenticate");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("refresh_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/authenticate", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "refresh_token"
        });

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response[Claims.Subject]);
    }

    [Fact]
    public async Task ProcessChallenge_UnknownEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.EnableDegradedMode());
        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/challenge", new OpenIddictRequest());
        });

        Assert.Equal(SR.GetResourceString(SR.ID0006), exception.Message);
    }

    [Fact]
    public async Task ProcessChallenge_InvalidEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetConfigurationEndpointUris("/challenge");

            options.AddEventHandler<HandleConfigurationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.GetAsync("/challenge");
        });

        Assert.Equal(SR.GetResourceString(SR.ID0006), exception.Message);
    }

    [Fact]
    public async Task ProcessChallenge_ReturnsDefaultErrorForAuthorizationRequestsWhenNoneIsSpecified()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetAuthorizationEndpointUris("/challenge");

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Nonce = "n-0S6_WzA2Mj",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = ResponseTypes.Code,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.Equal(Errors.AccessDenied, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2015), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2015), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessChallenge_ReturnsDefaultErrorForTokenRequestsWhenNoneIsSpecified()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/challenge");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Equal(Errors.InvalidGrant, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2024), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2024), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessChallenge_ReturnsDefaultErrorForUserInfoRequestsWhenNoneIsSpecified()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetUserInfoEndpointUris("/challenge");

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("SlAV32hkKG", context.Token);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.AccessToken)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<HandleUserInfoRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest
        {
            AccessToken = "SlAV32hkKG"
        });

        // Assert
        Assert.Equal(Errors.InsufficientAccess, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2025), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2025), response.ErrorUri);
    }

    [Theory]
    [InlineData("custom_error", null, null)]
    [InlineData("custom_error", "custom_description", null)]
    [InlineData("custom_error", "custom_description", "custom_uri")]
    [InlineData(null, "custom_description", null)]
    [InlineData(null, "custom_description", "custom_uri")]
    [InlineData(null, null, "custom_uri")]
    [InlineData(null, null, null)]
    public async Task ProcessChallenge_AllowsRejectingRequest(string? error, string? description, string? uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/challenge");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessChallengeContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Reject(error, description, uri);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Equal(error ?? Errors.InvalidRequest, response.Error);
        Assert.Equal(description, response.ErrorDescription);
        Assert.Equal(uri, response.ErrorUri);
    }

    [Fact]
    public async Task ProcessChallenge_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/challenge");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessChallengeContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.SetProperty("custom_response", new
                    {
                        name = "Bob le Bricoleur"
                    });

                    context.HandleRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task ProcessChallenge_ReturnsCustomParameters()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetTokenEndpointUris("/challenge");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessChallengeContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Parameters["boolean_parameter"] = true;
                    context.Parameters["integer_parameter"] = 42;
                    context.Parameters["string_parameter"] = "Bob l'Eponge";
                    context.Parameters["array_parameter"] = JsonSerializer.Deserialize<JsonElement>(@"[""Contoso"",""Fabrikam""]");
                    context.Parameters["object_parameter"] = JsonSerializer.Deserialize<JsonElement>(@"{""parameter"":""value""}");
                    context.Parameters["node_array_parameter"] = new JsonArray("Contoso", "Fabrikam");
                    context.Parameters["node_object_parameter"] = new JsonObject { ["parameter"] = "value" };

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.True((bool) response["boolean_parameter"]);
        Assert.Equal(JsonValueKind.True, ((JsonElement) response["boolean_parameter"]).ValueKind);
        Assert.Equal(42, (long) response["integer_parameter"]);
        Assert.Equal(JsonValueKind.Number, ((JsonElement) response["integer_parameter"]).ValueKind);
        Assert.Equal("Bob l'Eponge", (string?) response["string_parameter"]);
        Assert.Equal(JsonValueKind.String, ((JsonElement) response["string_parameter"]).ValueKind);
        Assert.Equal<IEnumerable<string?>?>(["Contoso", "Fabrikam"], (ImmutableArray<string?>?) response["array_parameter"]);
        Assert.Equal(JsonValueKind.Array, ((JsonElement) response["array_parameter"]).ValueKind);
        Assert.Equal("value", (string?) response["object_parameter"]?["parameter"]);
        Assert.Equal(JsonValueKind.Object, ((JsonElement) response["object_parameter"]).ValueKind);
        Assert.Equal<IEnumerable<string?>?>(["Contoso", "Fabrikam"], (ImmutableArray<string?>?) response["node_array_parameter"]);
        Assert.IsType<JsonArray>((JsonNode?) response["node_array_parameter"]);
        Assert.Equal("value", (string?) response["node_object_parameter"]?["parameter"]);
        Assert.IsType<JsonObject>((JsonNode?) response["node_object_parameter"]);
    }

    [Fact]
    public async Task ProcessSignIn_UnknownEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.EnableDegradedMode());
        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/signin", new OpenIddictRequest());
        });

        Assert.Equal(SR.GetResourceString(SR.ID0010), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_InvalidEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetConfigurationEndpointUris("/signin");

            options.AddEventHandler<HandleConfigurationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.GetAsync("/signin");
        });

        Assert.Equal(SR.GetResourceString(SR.ID0010), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_NullIdentityCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/connect/token", new OpenIddictRequest
            {
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            });
        });

        Assert.Equal(SR.GetResourceString(SR.ID0011), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_NullAuthenticationTypeCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity());

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/connect/token", new OpenIddictRequest
            {
                GrantType = GrantTypes.Password,
                Username = "johndoe",
                Password = "A3ddj3w"
            });
        });

        Assert.Equal(SR.GetResourceString(SR.ID0014), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_AuthenticatedIdentityFromDeviceAuthorizationEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleDeviceAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Test"));

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            });
        });

        Assert.Equal(SR.GetResourceString(SR.ID0012), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_MissingSubjectCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"));

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/connect/authorize", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            });
        });

        Assert.Equal(SR.GetResourceString(SR.ID0015), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_NonNullSubjectFromDeviceAuthorizationEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleDeviceAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity())
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/connect/device", new OpenIddictRequest
            {
                ClientId = "Fabrikam"
            });
        });

        Assert.Equal(SR.GetResourceString(SR.ID0013), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_InvalidClaimValueTypeCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, 42);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.PostAsync("/connect/authorize", new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                RedirectUri = "http://www.fabrikam.com/path",
                ResponseType = ResponseTypes.Code
            });
        });

        Assert.Equal(SR.FormatID0424(Claims.Subject), exception.Message);
    }

    [Fact]
    public async Task ProcessSignIn_ValidClaimValueTypeDoesNotCauseAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    var identity = new ClaimsIdentity("Bearer")
                        .SetTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                        .SetPresenters("Fabrikam")
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    identity.AddClaim(new Claim(Claims.AuthenticationMethodReference,
                        """["value"]""", JsonClaimValueTypes.JsonArray));

                    context.Principal = new ClaimsPrincipal(identity);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w",
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_ScopeDefaultsToOpenId()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal([Scopes.OpenId], context.Principal!.GetScopes(), StringComparer.Ordinal);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w",
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_ResourcesAreInferredFromAudiences()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetAudiences("http://www.fabrikam.com/")
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal(["http://www.fabrikam.com/"], context.Principal!.GetResources(), StringComparer.Ordinal);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.NotNull(response.AccessToken);
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_AllowsOverridingDefaultTokensSelection()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.GenerateAccessToken = context.IncludeAccessToken = false;
                    context.GenerateAuthorizationCode = context.IncludeAuthorizationCode = true;
                    context.GenerateDeviceCode = context.IncludeDeviceCode = true;
                    context.GenerateIdentityToken = context.IncludeIdentityToken = true;
                    context.GenerateRefreshToken = context.IncludeRefreshToken = true;
                    context.GenerateUserCode = context.IncludeUserCode = true;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Null(response.AccessToken);
        Assert.NotNull(response.Code);
        Assert.NotNull(response.DeviceCode);
        Assert.NotNull(response.IdToken);
        Assert.NotNull(response.RefreshToken);
        Assert.NotNull(response.UserCode);
    }

    [Fact]
    public async Task ProcessSignIn_NoTokenIsReturnedForNoneFlowRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.False(context.GenerateAccessToken);
                    Assert.False(context.GenerateAuthorizationCode);
                    Assert.False(context.GenerateDeviceCode);
                    Assert.False(context.GenerateIdentityToken);
                    Assert.False(context.GenerateRefreshToken);
                    Assert.False(context.GenerateUserCode);
                    Assert.False(context.IncludeAccessToken);
                    Assert.False(context.IncludeAuthorizationCode);
                    Assert.False(context.IncludeDeviceCode);
                    Assert.False(context.IncludeIdentityToken);
                    Assert.False(context.IncludeRefreshToken);
                    Assert.False(context.IncludeUserCode);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Nonce = "n-0S6_WzA2Mj",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = ResponseTypes.None,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.Null(response.AccessToken);
        Assert.Null(response.Code);
        Assert.Null(response.DeviceCode);
        Assert.Null(response.IdToken);
        Assert.Null(response.RefreshToken);
        Assert.Null(response.UserCode);
    }

    [Theory]
    [InlineData("code id_token token")]
    [InlineData("code token")]
    [InlineData("id_token token")]
    [InlineData("token")]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForImplicitAndHybridFlowRequests(string type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Nonce = "n-0S6_WzA2Mj",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = type,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForCodeGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("SplxlOBeZQQYbYS6WxSbIA", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.AuthorizationCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                        .SetPresenters("Fabrikam")
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = "SplxlOBeZQQYbYS6WxSbIA",
            GrantType = GrantTypes.AuthorizationCode
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForDeviceGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.DeviceCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity())
                        .SetTokenType(TokenTypeIdentifiers.Private.DeviceCode)
                        .SetPresenters("Fabrikam");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            DeviceCode = "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
            GrantType = GrantTypes.DeviceCode
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForRefreshTokenGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("8xLOxBtZp8", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "8xLOxBtZp8"
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForPasswordGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForClientCredentialsGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
            GrantType = GrantTypes.ClientCredentials,
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnAccessTokenIsReturnedForCustomGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.AllowCustomFlow("urn:ietf:params:oauth:grant-type:custom_grant");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAccessToken);
                    Assert.True(context.IncludeAccessToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = "urn:ietf:params:oauth:grant-type:custom_grant"
        });

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Theory]
    [InlineData("code")]
    [InlineData("code id_token")]
    [InlineData("code id_token token")]
    [InlineData("code token")]
    public async Task ProcessSignIn_AnAuthorizationCodeIsReturnedForCodeAndHybridFlowRequests(string type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateAuthorizationCode);
                    Assert.True(context.IncludeAuthorizationCode);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Nonce = "n-0S6_WzA2Mj",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = type,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.Code);
    }

    [Fact]
    public async Task ProcessSignIn_ADeviceCodeIsReturnedForDeviceAuthorizationRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity());

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateDeviceCode);
                    Assert.True(context.IncludeDeviceCode);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/device", new OpenIddictRequest
        {
            ClientId = "Fabrikam"
        });

        // Assert
        Assert.NotNull(response.DeviceCode);
    }

    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.DeviceCode)]
    [InlineData(GrantTypes.RefreshToken)]
    public async Task ProcessSignIn_ScopesAndResourcesCanBeOverriddenForAuthorizationCodeDeviceCodeAndRefreshTokenRequests(string type)
    {
        // Arrange
        var token = type switch
        {
            GrantTypes.AuthorizationCode => "SplxlOBeZQQYbYS6WxSbIA",
            GrantTypes.DeviceCode        => "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
            GrantTypes.RefreshToken      => "8xLOxBtZp8",

            _ => throw new InvalidOperationException()
        };

        var tokenType = type switch
        {
            GrantTypes.AuthorizationCode => TokenTypeIdentifiers.Private.AuthorizationCode,
            GrantTypes.DeviceCode        => TokenTypeIdentifiers.Private.DeviceCode,
            GrantTypes.RefreshToken      => TokenTypeIdentifiers.RefreshToken,

            _ => throw new InvalidOperationException()
        };

        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.RegisterResources("urn:contoso", "urn:fabrikam");
            options.RegisterScopes(Scopes.Profile);

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal(token, context.Token);
                    Assert.Equal([tokenType], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(tokenType)
                        .SetPresenters("Fabrikam")
                        .SetScopes(Scopes.Profile, Scopes.OfflineAccess)
                        .SetResources("urn:contoso", "urn:fabrikam")
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal([Scopes.Profile], context.AccessTokenPrincipal!.GetScopes(), StringComparer.Ordinal);
                    Assert.Equal(["urn:contoso"], context.AccessTokenPrincipal!.GetResources(), StringComparer.Ordinal);
                    Assert.Equal(["urn:contoso"], context.AccessTokenPrincipal!.GetAudiences(), StringComparer.Ordinal);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(PrepareAccessTokenPrincipal.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        var request = type switch
        {
            GrantTypes.AuthorizationCode => new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                Code = token,
                GrantType = GrantTypes.AuthorizationCode
            },

            GrantTypes.DeviceCode => new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                DeviceCode = token,
                GrantType = GrantTypes.DeviceCode
            },

            GrantTypes.RefreshToken => new OpenIddictRequest
            {
                ClientId = "Fabrikam",
                GrantType = GrantTypes.RefreshToken,
                RefreshToken = token
            },

            _ => throw new InvalidOperationException()
        };

        request.Scope = Scopes.Profile;
        request.Resources = ["urn:contoso"];

        // Act
        var response = await client.PostAsync("/connect/token", request);

        // Assert
        Assert.NotNull(response.AccessToken);
    }

    [Fact]
    public async Task ProcessSignIn_NoRefreshTokenIsReturnedWhenOfflineAccessScopeIsNotGranted()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.False(context.GenerateRefreshToken);
                    Assert.False(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Null(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_ARefreshTokenIsReturnedForCodeGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("SplxlOBeZQQYbYS6WxSbIA", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.AuthorizationCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                        .SetPresenters("Fabrikam")
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateRefreshToken);
                    Assert.True(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = "SplxlOBeZQQYbYS6WxSbIA",
            GrantType = GrantTypes.AuthorizationCode
        });

        // Assert
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_ARefreshTokenIsReturnedForDeviceGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.DeviceCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity())
                        .SetTokenType(TokenTypeIdentifiers.Private.DeviceCode)
                        .SetPresenters("Fabrikam");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateRefreshToken);
                    Assert.True(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            DeviceCode = "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
            GrantType = GrantTypes.DeviceCode
        });

        // Assert
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_ARefreshTokenIsReturnedForRefreshTokenGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("8xLOxBtZp8", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateRefreshToken);
                    Assert.True(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "8xLOxBtZp8"
        });

        // Assert
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_ARefreshTokenIsReturnedForPasswordGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateRefreshToken);
                    Assert.True(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_ARefreshTokenIsReturnedForClientCredentialsGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateRefreshToken);
                    Assert.True(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
            GrantType = GrantTypes.ClientCredentials,
        });

        // Assert
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_ARefreshTokenIsReturnedForCustomGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.AllowCustomFlow("urn:ietf:params:oauth:grant-type:custom_grant");

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateRefreshToken);
                    Assert.True(context.IncludeRefreshToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetScopes(Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = "urn:ietf:params:oauth:grant-type:custom_grant"
        });

        // Assert
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_NoIdentityTokenIsReturnedWhenOfflineAccessScopeIsNotGranted()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.False(context.GenerateIdentityToken);
                    Assert.False(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Null(response.IdToken);
    }

    [Theory]
    [InlineData("code id_token")]
    [InlineData("code id_token token")]
    [InlineData("id_token")]
    [InlineData("id_token token")]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForImplicitAndHybridFlowRequests(string type)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Nonce = "n-0S6_WzA2Mj",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = type,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForCodeGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("SplxlOBeZQQYbYS6WxSbIA", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.AuthorizationCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                        .SetPresenters("Fabrikam")
                        .SetScopes(Scopes.OpenId)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = "SplxlOBeZQQYbYS6WxSbIA",
            GrantType = GrantTypes.AuthorizationCode
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForDeviceGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.DeviceCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity())
                        .SetTokenType(TokenTypeIdentifiers.Private.DeviceCode)
                        .SetPresenters("Fabrikam");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetScopes(Scopes.OpenId)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            DeviceCode = "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
            GrantType = GrantTypes.DeviceCode
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForRefreshTokenGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("8xLOxBtZp8", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetScopes(Scopes.OpenId)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "8xLOxBtZp8"
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForPasswordGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w",
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForClientCredentialsGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            ClientSecret = "7Fjfp0ZBr1KtDRbnfVdmIw",
            GrantType = GrantTypes.ClientCredentials,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AnIdentityTokenIsReturnedForCustomGrantRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.AllowCustomFlow("urn:ietf:params:oauth:grant-type:custom_grant");

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateIdentityToken);
                    Assert.True(context.IncludeIdentityToken);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = "urn:ietf:params:oauth:grant-type:custom_grant",
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.NotNull(response.IdToken);
    }

    [Fact]
    public async Task ProcessSignIn_AUserCodeIsReturnedForDeviceAuthorizationRequests()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity());

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.True(context.GenerateUserCode);
                    Assert.True(context.IncludeUserCode);

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateGeneratedTokens.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/device", new OpenIddictRequest
        {
            ClientId = "Fabrikam"
        });

        // Assert
        Assert.NotNull(response.UserCode);
    }

    [Fact]
    public async Task ProcessSignIn_PrivateClaimsAreAutomaticallyRestored()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("8xLOxBtZp8", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetScopes(Scopes.OpenId, Scopes.OfflineAccess)
                        .SetClaim(Claims.Subject, "Bob le Bricoleur")
                        .SetClaim(Claims.Prefixes.Private + "_private_claim", "value");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.AddEventHandler<ProcessSignInContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal([Scopes.OfflineAccess, Scopes.OpenId],
                        context.Principal!.GetScopes().OrderBy(value => value, StringComparer.Ordinal), StringComparer.Ordinal);
                    Assert.Equal("value", context.Principal!.GetClaim(Claims.Prefixes.Private + "_private_claim"));

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "8xLOxBtZp8"
        });

        // Assert
        Assert.NotNull(response.IdToken);
        Assert.NotNull(response.RefreshToken);
    }

    [Fact]
    public async Task ProcessSignIn_AuthorizationCodeIsAutomaticallyRedeemed()
    {
        // Arrange
        var token = new OpenIddictToken();

        var manager = CreateTokenManager(mock =>
        {
            mock.Setup(manager => manager.FindByIdAsync("3E228451-1555-46F7-A471-951EFBA23A56", It.IsAny<CancellationToken>()))
                .ReturnsAsync(token);

            mock.Setup(manager => manager.GetIdAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync("3E228451-1555-46F7-A471-951EFBA23A56");

            mock.Setup(manager => manager.GetTypeAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync(TokenTypeIdentifiers.Private.AuthorizationCode);

            mock.Setup(manager => manager.HasStatusAsync(token, Statuses.Valid, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.TryRedeemAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictTokenDescriptor>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new OpenIddictToken());
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("SplxlOBeZQQYbYS6WxSbIA", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.Private.AuthorizationCode], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                        .SetPresenters("Fabrikam")
                        .SetTokenId("3E228451-1555-46F7-A471-951EFBA23A56")
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(CreateApplicationManager(mock =>
            {
                var application = new OpenIddictApplication();

                mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(application);

                mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(true);

                mock.Setup(manager => manager.GetSettingsAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(((ImmutableDictionary<string, string>) [with(StringComparer.Ordinal)])
                        .SetItem(Settings.TokenLifetimes.AccessToken, TimeSpan.FromMinutes(5).ToString("c", CultureInfo.InvariantCulture)));
            }));

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            Code = "SplxlOBeZQQYbYS6WxSbIA",
            GrantType = GrantTypes.AuthorizationCode,
            RedirectUri = "http://www.fabrikam.com/path"
        });

        // Assert
        Mock.Get(manager).Verify(manager => manager.FindByIdAsync("3E228451-1555-46F7-A471-951EFBA23A56", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.TryRedeemAsync(token, It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessSignIn_RefreshTokenIsAutomaticallyRedeemedWhenRollingTokensAreEnabled()
    {
        // Arrange
        var token = new OpenIddictToken();

        var manager = CreateTokenManager(mock =>
        {
            mock.Setup(manager => manager.FindByIdAsync("60FFF7EA-F98E-437B-937E-5073CC313103", It.IsAny<CancellationToken>()))
                .ReturnsAsync(token);

            mock.Setup(manager => manager.GetIdAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync("60FFF7EA-F98E-437B-937E-5073CC313103");

            mock.Setup(manager => manager.GetTypeAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync(TokenTypeIdentifiers.RefreshToken);

            mock.Setup(manager => manager.HasStatusAsync(token, Statuses.Redeemed, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.HasStatusAsync(token, Statuses.Valid, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.TryRedeemAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictTokenDescriptor>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new OpenIddictToken());
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.DisableAuthorizationStorage();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("8xLOxBtZp8", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetScopes(Scopes.OpenId, Scopes.OfflineAccess)
                        .SetTokenId("60FFF7EA-F98E-437B-937E-5073CC313103")
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "8xLOxBtZp8"
        });

        // Assert
        Assert.NotNull(response.RefreshToken);

        Mock.Get(manager).Verify(manager => manager.FindByIdAsync("60FFF7EA-F98E-437B-937E-5073CC313103", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.TryRedeemAsync(token, It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessSignIn_RefreshTokenIsNotRedeemedWhenRollingTokensAreDisabled()
    {
        // Arrange
        var token = new OpenIddictToken();

        var manager = CreateTokenManager(mock =>
        {
            mock.Setup(manager => manager.FindByIdAsync("60FFF7EA-F98E-437B-937E-5073CC313103", It.IsAny<CancellationToken>()))
                .ReturnsAsync(token);

            mock.Setup(manager => manager.GetTypeAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync(TokenTypeIdentifiers.RefreshToken);

            mock.Setup(manager => manager.HasStatusAsync(token, Statuses.Redeemed, It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.HasStatusAsync(token, Statuses.Valid, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictTokenDescriptor>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new OpenIddictToken());
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.DisableAuthorizationStorage();
            options.DisableRollingRefreshTokens();

            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("8xLOxBtZp8", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.RefreshToken], context.ValidTokenTypes, StringComparer.Ordinal);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.RefreshToken)
                        .SetScopes(Scopes.OpenId, Scopes.OfflineAccess)
                        .SetTokenId("60FFF7EA-F98E-437B-937E-5073CC313103")
                        .SetClaim(Claims.Subject, "Bob le Bricoleur");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });

            options.Services.AddSingleton(manager);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "8xLOxBtZp8"
        });

        // Assert
        Assert.NotNull(response.RefreshToken);

        Mock.Get(manager).Verify(manager => manager.FindByIdAsync("60FFF7EA-F98E-437B-937E-5073CC313103", It.IsAny<CancellationToken>()), Times.AtLeastOnce());
        Mock.Get(manager).Verify(manager => manager.TryRedeemAsync(token, It.IsAny<CancellationToken>()), Times.Never());
    }

    [Fact]
    public async Task ProcessSignIn_AdHocAuthorizationIsAutomaticallyCreated()
    {
        // Arrange
        var token = new OpenIddictToken();

        var manager = CreateAuthorizationManager(mock =>
        {
            mock.Setup(manager => manager.FindByIdAsync("1AF06AB2-A0FC-4E3D-86AF-E04DA8C7BE70", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new OpenIddictAuthorization());

            mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictAuthorizationDescriptor>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new OpenIddictAuthorization());
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(CreateApplicationManager(mock =>
            {
                var application = new OpenIddictApplication();

                mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(application);

                mock.Setup(manager => manager.ValidateRedirectUriAsync(application, "http://www.fabrikam.com/path", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(true);

                mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(true);

                mock.Setup(manager => manager.GetIdAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync("3E228451-1555-46F7-A471-951EFBA23A56");

                mock.Setup(manager => manager.GetSettingsAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync([with(StringComparer.Ordinal)]);
            }));

            options.Services.AddSingleton(CreateTokenManager(mock =>
            {
                mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictTokenDescriptor>(), It.IsAny<CancellationToken>()))
                    .ReturnsAsync(token);

                mock.Setup(manager => manager.GetIdAsync(token, It.IsAny<CancellationToken>()))
                    .ReturnsAsync("3E228451-1555-46F7-A471-951EFBA23A56");

                mock.Setup(manager => manager.FindByIdAsync("3E228451-1555-46F7-A471-951EFBA23A56", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(token);
            }));

            options.Services.AddSingleton(manager);

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = ResponseTypes.Code,
        });

        // Assert
        Assert.NotNull(response.Code);

        Mock.Get(manager).Verify(manager => manager.CreateAsync(
            It.Is<OpenIddictAuthorizationDescriptor>(descriptor =>
                descriptor.ApplicationId == "3E228451-1555-46F7-A471-951EFBA23A56" &&
                descriptor.CreationDate != null &&
                descriptor.Subject == "Bob le Magnifique" &&
                descriptor.Type == AuthorizationTypes.AdHoc),
            It.IsAny<CancellationToken>()), Times.Once());
    }

    [Fact]
    public async Task ProcessSignIn_AdHocAuthorizationIsNotCreatedWhenAuthorizationStorageIsDisabled()
    {
        // Arrange
        var token = new OpenIddictToken();

        var manager = CreateAuthorizationManager(mock =>
        {
            mock.Setup(manager => manager.FindByIdAsync("1AF06AB2-A0FC-4E3D-86AF-E04DA8C7BE70", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new OpenIddictAuthorization());
        });

        await using var server = await CreateServerAsync(options =>
        {
            options.Services.AddSingleton(CreateApplicationManager(mock =>
            {
                var application = new OpenIddictApplication();

                mock.Setup(manager => manager.FindByClientIdAsync("Fabrikam", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(application);

                mock.Setup(manager => manager.ValidateRedirectUriAsync(application, "http://www.fabrikam.com/path", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(true);

                mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Public, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(true);

                mock.Setup(manager => manager.GetIdAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync("3E228451-1555-46F7-A471-951EFBA23A56");

                mock.Setup(manager => manager.GetSettingsAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync([with(StringComparer.Ordinal)]);
            }));

            options.Services.AddSingleton(CreateTokenManager(mock =>
            {
                mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictTokenDescriptor>(), It.IsAny<CancellationToken>()))
                    .ReturnsAsync(token);

                mock.Setup(manager => manager.GetIdAsync(token, It.IsAny<CancellationToken>()))
                    .ReturnsAsync("3E228451-1555-46F7-A471-951EFBA23A56");

                mock.Setup(manager => manager.FindByIdAsync("3E228451-1555-46F7-A471-951EFBA23A56", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(token);
            }));

            options.Services.AddSingleton(manager);

            options.DisableAuthorizationStorage();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = ResponseTypes.Code,
        });

        // Assert
        Assert.NotNull(response.Code);

        Mock.Get(manager).Verify(manager => manager.CreateAsync(It.IsAny<OpenIddictAuthorizationDescriptor>(), It.IsAny<CancellationToken>()), Times.Never());
    }

    [Fact]
    public async Task ProcessSignIn_ExpiresInIsReturnedWhenExpirationDateIsKnown()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.NotNull(response.ExpiresIn);
    }

    [Fact]
    public async Task ProcessSignIn_ScopesAreReturnedWhenTheyDifferFromRequestedScopes()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.RegisterScopes(Scopes.Phone, Scopes.Profile);

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetScopes(Scopes.Profile)
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w",
            Scope = "openid phone profile"
        });

        // Assert
        Assert.Equal(Scopes.Profile, response.Scope);
    }

    [Theory]
    [InlineData("custom_error", null, null)]
    [InlineData("custom_error", "custom_description", null)]
    [InlineData("custom_error", "custom_description", "custom_uri")]
    [InlineData(null, "custom_description", null)]
    [InlineData(null, "custom_description", "custom_uri")]
    [InlineData(null, null, "custom_uri")]
    [InlineData(null, null, null)]
    public async Task ProcessSignIn_AllowsRejectingRequest(string? error, string? description, string? uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Reject(error, description, uri);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/authorize", new OpenIddictRequest
        {
            ClientId = "Fabrikam",
            RedirectUri = "http://www.fabrikam.com/path",
            ResponseType = ResponseTypes.Code,
            Scope = Scopes.OpenId
        });

        // Assert
        Assert.Equal(error ?? Errors.InvalidRequest, response.Error);
        Assert.Equal(description, response.ErrorDescription);
        Assert.Equal(uri, response.ErrorUri);
    }

    [Fact]
    public async Task ProcessSignIn_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.SetProperty("custom_response", new
                    {
                        name = "Bob le Bricoleur"
                    });

                    context.HandleRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task ProcessSignIn_ReturnsCustomParameters()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetClaim(Claims.Subject, "Bob le Magnifique");

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignInContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Parameters["boolean_parameter"] = true;
                    context.Parameters["integer_parameter"] = 42;
                    context.Parameters["string_parameter"] = "Bob l'Eponge";
                    context.Parameters["array_parameter"] = JsonSerializer.Deserialize<JsonElement>(@"[""Contoso"",""Fabrikam""]");
                    context.Parameters["object_parameter"] = JsonSerializer.Deserialize<JsonElement>(@"{""parameter"":""value""}");
                    context.Parameters["node_array_parameter"] = new JsonArray("Contoso", "Fabrikam");
                    context.Parameters["node_object_parameter"] = new JsonObject { ["parameter"] = "value" };
                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/token", new OpenIddictRequest
        {
            GrantType = GrantTypes.Password,
            Username = "johndoe",
            Password = "A3ddj3w"
        });

        // Assert
        Assert.True((bool) response["boolean_parameter"]);
        Assert.Equal(JsonValueKind.True, ((JsonElement) response["boolean_parameter"]).ValueKind);
        Assert.Equal(42, (long) response["integer_parameter"]);
        Assert.Equal(JsonValueKind.Number, ((JsonElement) response["integer_parameter"]).ValueKind);
        Assert.Equal("Bob l'Eponge", (string?) response["string_parameter"]);
        Assert.Equal(JsonValueKind.String, ((JsonElement) response["string_parameter"]).ValueKind);
        Assert.Equal<IEnumerable<string?>?>(["Contoso", "Fabrikam"], (ImmutableArray<string?>?) response["array_parameter"]);
        Assert.Equal(JsonValueKind.Array, ((JsonElement) response["array_parameter"]).ValueKind);
        Assert.Equal("value", (string?) response["object_parameter"]?["parameter"]);
        Assert.Equal(JsonValueKind.Object, ((JsonElement) response["object_parameter"]).ValueKind);
        Assert.Equal<IEnumerable<string?>?>(["Contoso", "Fabrikam"], (ImmutableArray<string?>?) response["node_array_parameter"]);
        Assert.IsType<JsonArray>((JsonNode?) response["node_array_parameter"]);
        Assert.Equal("value", (string?) response["node_object_parameter"]?["parameter"]);
        Assert.IsType<JsonObject>((JsonNode?) response["node_object_parameter"]);
    }

    [Fact]
    public async Task ProcessSignOut_InvalidEndpointCausesAnException()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();
            options.SetConfigurationEndpointUris("/signout");

            options.AddEventHandler<HandleConfigurationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(delegate
        {
            return client.GetAsync("/signout");
        });

        Assert.Equal(SR.GetResourceString(SR.ID0024), exception.Message);
    }

    [Theory]
    [InlineData("custom_error", null, null)]
    [InlineData("custom_error", "custom_description", null)]
    [InlineData("custom_error", "custom_description", "custom_uri")]
    [InlineData(null, "custom_description", null)]
    [InlineData(null, "custom_description", "custom_uri")]
    [InlineData(null, null, "custom_uri")]
    [InlineData(null, null, null)]
    public async Task ProcessSignOut_AllowsRejectingRequest(string? error, string? description, string? uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SignOut();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignOutContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Reject(error, description, uri);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Equal(error ?? Errors.InvalidRequest, response.Error);
        Assert.Equal(description, response.ErrorDescription);
        Assert.Equal(uri, response.ErrorUri);
    }

    [Fact]
    public async Task ProcessSignOut_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SignOut();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignOutContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.SetProperty("custom_response", new
                    {
                        name = "Bob le Bricoleur"
                    });

                    context.HandleRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task ProcessSignOut_BackchannelLogoutRequestsAreNotSentWithoutLoginIdentifier()
    {
        // Arrange
        var requests = new ConcurrentBag<string>();
        var invoked = false;

        using var handler = new BackchannelLogoutHttpMessageHandler(request =>
        {
            requests.Add(request.RequestUri!.AbsolutePath);

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent)
            {
                Content = new ByteArrayContent([])
            });
        });

        await using var server = await CreateServerAsync(options =>
        {
            ConfigureBackchannelLogout(options, handler);

            options.AddEventHandler<ProcessSignOutContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.LoginId = null;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(EvaluateBackchannelLogoutRequests.Descriptor.Order - 250);
            });

            options.AddEventHandler<ProcessSignOutContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.False(context.SendBackchannelLogoutRequests);
                    Assert.Empty(context.BackchannelLogoutRequests);
                    Assert.Empty(context.BackchannelLogoutResponses);

                    invoked = true;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(SendBackchannelLogoutRequests.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Empty(response.GetParameters());
        Assert.Empty(requests);
        Assert.True(invoked);
    }

    [Theory]
    [InlineData("session", 6311, null, null)]
    [InlineData("application_id", 6312, "session-1", null)]
    [InlineData("application", 6313, "session-1", "application-1")]
    [InlineData("client_id", 6314, "session-1", "application-1")]
    [InlineData("subject", 6315, "session-1", "client-1")]
    [InlineData("uri", 6316, "session-1", "client-1")]
    public async Task ProcessSignOut_SessionsWithMissingBackchannelLogoutDetailsAreIgnored(
        string missing, int identifier, string? sessionId, string? applicationOrClientId)
    {
        // Arrange
        var requests = new ConcurrentBag<string>();
        var logger = new Mock<ILogger<OpenIddictServerDispatcher>>();
        var invoked = false;

        using var handler = new BackchannelLogoutHttpMessageHandler(request =>
        {
            requests.Add(request.RequestUri!.AbsolutePath);

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent)
            {
                Content = new ByteArrayContent([])
            });
        });

        await using var server = await CreateServerAsync(options =>
        {
            ConfigureBackchannelLogout(options, handler, missing);
            options.Services.AddSingleton(logger.Object);

            options.AddEventHandler<ProcessSignOutContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Single(context.BackchannelLogoutSessions);
                    Assert.Single(context.BackchannelLogoutRequests);
                    Assert.Single(context.BackchannelLogoutResponses);
                    Assert.True(context.BackchannelLogoutResponses.ContainsKey("session-2"));

                    invoked = true;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(SendBackchannelLogoutRequests.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Empty(response.GetParameters());
        Assert.Equal("/client-2", Assert.Single(requests));
        Assert.True(invoked);

        var entry = Assert.Single(logger.Invocations, invocation =>
            string.Equals(invocation.Method.Name, "Log", StringComparison.Ordinal) &&
            invocation.Arguments[1] is EventId id && id.Id is >= 6311 and <= 6316);

        Assert.Equal(LogLevel.Information, entry.Arguments[0]);
        Assert.Equal(identifier, ((EventId) entry.Arguments[1]).Id);

        var state = Assert.IsAssignableFrom<IReadOnlyList<KeyValuePair<string, object?>>>(entry.Arguments[2]);

        Assert.Equal(SR.GetResourceString($"ID{identifier.ToString(CultureInfo.InvariantCulture)}"),
            state.Single(parameter => string.Equals(parameter.Key, "{OriginalFormat}", StringComparison.Ordinal)).Value);

        if (sessionId is not null)
        {
            Assert.Equal(sessionId, state.Single(parameter => string.Equals(parameter.Key, "SessionId", StringComparison.Ordinal)).Value);
        }

        if (applicationOrClientId is not null)
        {
            var name = missing is "application" or "client_id" ? "ApplicationId" : "ClientId";
            Assert.Equal(applicationOrClientId, state.Single(parameter => string.Equals(parameter.Key, name, StringComparison.Ordinal)).Value);
        }
    }

    [Theory]
    [InlineData(204, null, null, true)]
    [InlineData(200, "application/json", "{}", true)]
    [InlineData(200, "application/json", "{\"custom_parameter\":42}", true)]
    [InlineData(200, "application/json", "{\"error\":\"invalid_request\"}", false)]
    [InlineData(200, "application/json", "{\"error\":42}", false)]
    [InlineData(200, "application/json", "{\"error_description\":[]}", false)]
    [InlineData(200, "application/json", "{\"error_uri\":{}}", false)]
    [InlineData(200, "application/json", "{", false)]
    [InlineData(200, "application/json", "", false)]
    [InlineData(500, null, null, false)]
    public async Task ProcessSignOut_BackchannelLogoutResponsesAreValidatedWithoutInterruptingOtherRequests(
        int status, string? contentType, string? content, bool accepted)
    {
        // Arrange
        var requests = new ConcurrentDictionary<string, (HttpMethod Method, string? ContentType, string Body)>(StringComparer.Ordinal);
        var invoked = false;

        using var handler = new BackchannelLogoutHttpMessageHandler(async request =>
        {
            var path = request.RequestUri!.AbsolutePath;

            requests[path] = (request.Method, request.Content?.Headers.ContentType?.MediaType,
                request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync());

            var response = new HttpResponseMessage(path is "/client-1" ? (HttpStatusCode) status : HttpStatusCode.NoContent)
            {
                Content = path is "/client-1" && contentType is not null ?
                    new StringContent(content!, Encoding.UTF8, contentType) : new ByteArrayContent([])
            };

            return response;
        });

        await using var server = await CreateServerAsync(options =>
        {
            ConfigureBackchannelLogout(options, handler);

            options.AddEventHandler<ProcessSignOutContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal(2, context.BackchannelLogoutRequests.Count);
                    Assert.Equal(accepted ? 2 : 1, context.BackchannelLogoutResponses.Count);
                    Assert.Equal(accepted, context.BackchannelLogoutResponses.ContainsKey("session-1"));
                    Assert.True(context.BackchannelLogoutResponses.ContainsKey("session-2"));

                    foreach (var index in new[] { "1", "2" })
                    {
                        var request = requests[$"/client-{index}"];

                        Assert.Equal(HttpMethod.Post, request.Method);
                        Assert.Equal("application/x-www-form-urlencoded", request.ContentType);

                        var token = context.BackchannelLogoutRequests[$"session-{index}"].LogoutToken;

                        Assert.False(string.IsNullOrEmpty(token));
                        Assert.Equal($"logout_token={Uri.EscapeDataString(token!)}", request.Body);

                        var jwt = new JsonWebToken(token);

                        Assert.Equal(JsonWebTokenTypes.BackchannelLogoutToken, jwt.Typ);
                        Assert.Equal("http://localhost/", jwt.Issuer);
                        Assert.Equal($"client-{index}", Assert.Single(jwt.Audiences));
                        Assert.Equal($"subject-{index}", jwt.GetClaim(Claims.Subject).Value);
                        Assert.Equal($"session-{index}", jwt.GetClaim(Claims.SessionId).Value);
                        Assert.False(string.IsNullOrEmpty(jwt.GetClaim(Claims.JwtId).Value));
                        Assert.NotNull(jwt.GetClaim(Claims.IssuedAt));
                        Assert.NotNull(jwt.GetClaim(Claims.ExpiresAt));
                        Assert.False(jwt.TryGetClaim(Claims.Nonce, out _));

                        using var events = JsonDocument.Parse(jwt.GetClaim(Claims.Events).Value);

                        Assert.Equal(JsonValueKind.Object, events.RootElement
                            .GetProperty("http://schemas.openid.net/event/backchannel-logout").ValueKind);
                    }

                    if (accepted && content is "{\"custom_parameter\":42}")
                    {
                        Assert.Equal(42, (long) context.BackchannelLogoutResponses["session-1"]["custom_parameter"]);
                    }

                    invoked = true;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(SendBackchannelLogoutRequests.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Empty(response.GetParameters());
        Assert.Equal(2, requests.Count);
        Assert.True(invoked);
    }

    [Fact]
    public async Task ProcessSignOut_BackchannelLogoutEventsCanCustomizeRequestsAndResponses()
    {
        // Arrange
        var requests = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        var events = new ConcurrentDictionary<string, ConcurrentQueue<string>>(StringComparer.Ordinal);
        var invoked = false;

        using var handler = new BackchannelLogoutHttpMessageHandler(async request =>
        {
            requests[request.RequestUri!.AbsolutePath] = await request.Content!.ReadAsStringAsync();

            return new HttpResponseMessage(HttpStatusCode.NoContent)
            {
                Content = new ByteArrayContent([])
            };
        });

        await using var server = await CreateServerAsync(options =>
        {
            ConfigureBackchannelLogout(options, handler);

            options.AddEventHandler<PrepareBackchannelLogoutRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    events.GetOrAdd(context.RemoteUri!.AbsolutePath, _ => new()).Enqueue("prepare");
                    context.Request["custom_parameter"] = "custom_value";

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });

            options.AddEventHandler<ApplyBackchannelLogoutRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    events.GetOrAdd(context.RemoteUri!.AbsolutePath, _ => new()).Enqueue("apply");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });

            options.AddEventHandler<ExtractBackchannelLogoutResponseContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    events.GetOrAdd(context.RemoteUri!.AbsolutePath, _ => new()).Enqueue("extract");

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MaxValue);
            });

            options.AddEventHandler<HandleBackchannelLogoutResponseContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    events.GetOrAdd(context.RemoteUri!.AbsolutePath, _ => new()).Enqueue("handle");
                    context.Response["custom_parameter"] = "custom_response";

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MaxValue);
            });

            options.AddEventHandler<ProcessSignOutContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal(2, context.BackchannelLogoutResponses.Count);

                    foreach (var index in new[] { "1", "2" })
                    {
                        Assert.Equal("custom_response", (string?) context.BackchannelLogoutResponses[$"session-{index}"]["custom_parameter"]);
                    }

                    invoked = true;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(SendBackchannelLogoutRequests.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Empty(response.GetParameters());
        Assert.True(invoked);
        Assert.Equal(2, requests.Count);
        Assert.Equal(2, events.Count);

        foreach (var index in new[] { "1", "2" })
        {
            Assert.Contains("custom_parameter=custom_value", requests[$"/client-{index}"], StringComparison.Ordinal);
            Assert.Equal("prepare,apply,extract,handle", string.Join(',', events[$"/client-{index}"]));
        }
    }

    [Theory]
    [InlineData("prepare")]
    [InlineData("apply")]
    [InlineData("extract")]
    [InlineData("handle")]
    public async Task ProcessSignOut_RejectedBackchannelLogoutEventDoesNotInterruptOtherRequests(string stage)
    {
        // Arrange
        var requests = new ConcurrentBag<string>();
        var invoked = false;

        using var handler = new BackchannelLogoutHttpMessageHandler(request =>
        {
            requests.Add(request.RequestUri!.AbsolutePath);

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent)
            {
                Content = new ByteArrayContent([])
            });
        });

        await using var server = await CreateServerAsync(options =>
        {
            ConfigureBackchannelLogout(options, handler);

            options.AddEventHandler<PrepareBackchannelLogoutRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    if (stage is "prepare" && context.RemoteUri!.AbsolutePath is "/client-1")
                    {
                        context.Reject(Errors.InvalidRequest);
                    }

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });

            options.AddEventHandler<ApplyBackchannelLogoutRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    if (stage is "apply" && context.RemoteUri!.AbsolutePath is "/client-1")
                    {
                        context.Reject(Errors.InvalidRequest);
                    }

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });

            options.AddEventHandler<ExtractBackchannelLogoutResponseContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    if (stage is "extract" && context.RemoteUri!.AbsolutePath is "/client-1")
                    {
                        context.Reject(Errors.InvalidRequest);
                    }

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });

            options.AddEventHandler<HandleBackchannelLogoutResponseContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    if (stage is "handle" && context.RemoteUri!.AbsolutePath is "/client-1")
                    {
                        context.Reject(Errors.InvalidRequest);
                    }

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });

            options.AddEventHandler<ProcessSignOutContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Single(context.BackchannelLogoutResponses);
                    Assert.True(context.BackchannelLogoutResponses.ContainsKey("session-2"));

                    invoked = true;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(SendBackchannelLogoutRequests.Descriptor.Order + 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest());

        // Assert
        Assert.Empty(response.GetParameters());
        Assert.True(invoked);
        Assert.Contains(requests, path => string.Equals(path, "/client-2", StringComparison.Ordinal));
        Assert.Equal(stage is "extract" or "handle", requests.Any(path => string.Equals(path, "/client-1", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task ProcessSignOut_ReturnsCustomParameters()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.EnableDegradedMode();

            options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SignOut();

                    return ValueTask.CompletedTask;
                }));

            options.AddEventHandler<ProcessSignOutContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Parameters["boolean_parameter"] = true;
                    context.Parameters["integer_parameter"] = 42;
                    context.Parameters["string_parameter"] = "Bob l'Eponge";

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/connect/endsession", new OpenIddictRequest
        {
            PostLogoutRedirectUri = "http://www.fabrikam.com/path",
            State = "af0ifjsldkj"
        });

        // Assert
        Assert.True((bool) response["boolean_parameter"]);
        Assert.Equal(42, (long) response["integer_parameter"]);
        Assert.Equal("Bob l'Eponge", (string?) response["string_parameter"]);
    }

    protected virtual void ConfigureServices(IServiceCollection services)
    {
        services.AddOpenIddict()
            .AddCore(options =>
            {
                options.SetDefaultApplicationEntity<OpenIddictApplication>()
                       .SetDefaultAuthorizationEntity<OpenIddictAuthorization>()
                       .SetDefaultResourceEntity<OpenIddictResource>()
                       .SetDefaultScopeEntity<OpenIddictScope>()
                       .SetDefaultSessionEntity<OpenIddictSession>()
                       .SetDefaultTokenEntity<OpenIddictToken>();

                options.Services.AddSingleton(CreateApplicationManager())
                                .AddSingleton(CreateAuthorizationManager())
                                .AddSingleton(CreateResourceManager())
                                .AddSingleton(CreateScopeManager())
                                .AddSingleton(CreateSessionManager())
                                .AddSingleton(CreateTokenManager());

                options.DisableAutomaticAuthorizationPruning()
                       .DisableAutomaticSessionPruning()
                       .DisableAutomaticTokenPruning();
            })

            .AddServer(options =>
            {
                // Enable the tested endpoints.
                options.SetAuthorizationEndpointUris("/connect/authorize")
                       .SetConfigurationEndpointUris("/.well-known/openid-configuration")
                       .SetJsonWebKeySetEndpointUris("/.well-known/jwks")
                       .SetDeviceAuthorizationEndpointUris("/connect/device")
                       .SetIntrospectionEndpointUris("/connect/introspect")
                       .SetEndSessionEndpointUris("/connect/endsession")
                       .SetPushedAuthorizationEndpointUris("/connect/par")
                       .SetRevocationEndpointUris("/connect/revoke")
                       .SetTokenEndpointUris("/connect/token")
                       .SetUserInfoEndpointUris("/connect/userinfo")
                       .SetEndUserVerificationEndpointUris("/connect/verification");

                options.AllowAuthorizationCodeFlow()
                       .AllowClientCredentialsFlow()
                       .AllowDeviceAuthorizationFlow()
                       .AllowHybridFlow()
                       .AllowImplicitFlow()
                       .AllowNoneFlow()
                       .AllowPasswordFlow()
                       .AllowRefreshTokenFlow()
                       .AllowTokenExchangeFlow();

                // Accept anonymous clients by default.
                options.AcceptAnonymousClients();

                // Disable permission enforcement by default.
                options.IgnoreAudiencePermissions()
                       .IgnoreEndpointPermissions()
                       .IgnoreGrantTypePermissions()
                       .IgnoreResourcePermissions()
                       .IgnoreResponseTypePermissions()
                       .IgnoreScopePermissions();

                options.AddSigningCertificate(
                    assembly: typeof(OpenIddictServerIntegrationTests).Assembly,
                    resource: "OpenIddict.Server.IntegrationTests.Certificate.pfx",
                    password: "Owin.Security.OpenIdConnect.Server");

                options.AddEncryptionCertificate(
                    assembly: typeof(OpenIddictServerIntegrationTests).Assembly,
                    resource: "OpenIddict.Server.IntegrationTests.Certificate.pfx",
                    password: "Owin.Security.OpenIdConnect.Server");

                options.AddEventHandler<ValidateAuthorizationRequestContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<ValidateDeviceAuthorizationRequestContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<ValidateEndSessionRequestContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<ValidateEndUserVerificationRequestContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<ValidatePushedAuthorizationRequestContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<ProcessAuthenticationContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<ValidateTokenContext>(builder =>
                    builder.UseInlineHandler(context => default));

                options.AddEventHandler<GenerateTokenContext>(builder =>
                    builder.UseInlineHandler(context => default));
            });
    }

    protected abstract ValueTask<OpenIddictServerIntegrationTestServer> CreateServerAsync(
        Action<OpenIddictServerBuilder>? configuration = null);

    private void ConfigureBackchannelLogout(OpenIddictServerBuilder options, HttpMessageHandler handler, string? missing = null)
    {
        options.EnableDegradedMode();
        options.UseSystemNetHttp();

        var factory = new Mock<IHttpClientFactory>();

        factory.Setup(factory => factory.CreateClient(It.IsAny<string>()))
            .Returns(() => new HttpClient(handler, disposeHandler: false));

        options.Services.AddSingleton(factory.Object);

        var sessions = new[] { new OpenIddictSession(), new OpenIddictSession() };
        var applications = new[] { new OpenIddictApplication(), new OpenIddictApplication() };

        options.Services.AddSingleton(CreateSessionManager(mock =>
        {
            mock.Setup(manager => manager.FindByLoginIdAsync("login-id", It.IsAny<CancellationToken>()))
                .Returns(sessions.ToAsyncEnumerable());

            for (var index = 0; index < sessions.Length; index++)
            {
                var session = sessions[index];
                var identifier = (index + 1).ToString(CultureInfo.InvariantCulture);

                mock.Setup(manager => manager.GetIdAsync(session, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(index is 0 && missing is "session" ? null : $"session-{identifier}");

                mock.Setup(manager => manager.GetApplicationIdAsync(session, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(index is 0 && missing is "application_id" ? null : $"application-{identifier}");

                mock.Setup(manager => manager.GetSubjectAsync(session, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(index is 0 && missing is "subject" ? null : $"subject-{identifier}");
            }
        }));

        options.Services.AddSingleton(CreateApplicationManager(mock =>
        {
            for (var index = 0; index < applications.Length; index++)
            {
                var application = applications[index];
                var identifier = (index + 1).ToString(CultureInfo.InvariantCulture);

                mock.Setup(manager => manager.FindByIdAsync($"application-{identifier}", It.IsAny<CancellationToken>()))
                    .ReturnsAsync(index is 0 && missing is "application" ? null : application);

                mock.Setup(manager => manager.GetClientIdAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(index is 0 && missing is "client_id" ? null : $"client-{identifier}");

                mock.Setup(manager => manager.GetBackchannelLogoutUriAsync(application, It.IsAny<CancellationToken>()))
                    .ReturnsAsync(index is 0 && missing is "uri" ? null : $"http://localhost/client-{identifier}");
            }
        }));

        options.AddEventHandler<HandleEndSessionRequestContext>(builder =>
            builder.UseInlineHandler(context =>
            {
                context.SignOut();

                return ValueTask.CompletedTask;
            }));

        options.AddEventHandler<ProcessSignOutContext>(builder =>
        {
            builder.UseInlineHandler(context =>
            {
                context.LoginId = "login-id";

                return ValueTask.CompletedTask;
            });

            builder.SetOrder(EvaluateBackchannelLogoutRequests.Descriptor.Order - 500);
        });
    }

    private sealed class BackchannelLogoutHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => handler(request);
    }

    protected OpenIddictApplicationManager<OpenIddictApplication> CreateApplicationManager(
        Action<Mock<OpenIddictApplicationManager<OpenIddictApplication>>>? configuration = null)
    {
        var manager = new Mock<OpenIddictApplicationManager<OpenIddictApplication>>(
            Mock.Of<IOpenIddictApplicationCache<OpenIddictApplication>>(),
            OutputHelper.ToLogger<OpenIddictApplicationManager<OpenIddictApplication>>(),
            Mock.Of<IOptionsMonitor<OpenIddictCoreOptions>>(),
            Mock.Of<IOpenIddictApplicationStore<OpenIddictApplication>>());

        configuration?.Invoke(manager);

        return manager.Object;
    }

    protected OpenIddictAuthorizationManager<OpenIddictAuthorization> CreateAuthorizationManager(
        Action<Mock<OpenIddictAuthorizationManager<OpenIddictAuthorization>>>? configuration = null)
    {
        var manager = new Mock<OpenIddictAuthorizationManager<OpenIddictAuthorization>>(
            Mock.Of<IOpenIddictAuthorizationCache<OpenIddictAuthorization>>(),
            OutputHelper.ToLogger<OpenIddictAuthorizationManager<OpenIddictAuthorization>>(),
            Mock.Of<IOptionsMonitor<OpenIddictCoreOptions>>(),
            Mock.Of<IOpenIddictAuthorizationStore<OpenIddictAuthorization>>());

        configuration?.Invoke(manager);

        return manager.Object;
    }

    protected OpenIddictResourceManager<OpenIddictResource> CreateResourceManager(
        Action<Mock<OpenIddictResourceManager<OpenIddictResource>>>? configuration = null)
    {
        var manager = new Mock<OpenIddictResourceManager<OpenIddictResource>>(
            Mock.Of<IOpenIddictResourceCache<OpenIddictResource>>(),
            OutputHelper.ToLogger<OpenIddictResourceManager<OpenIddictResource>>(),
            Mock.Of<IOptionsMonitor<OpenIddictCoreOptions>>(),
            Mock.Of<IOpenIddictResourceStore<OpenIddictResource>>());

        configuration?.Invoke(manager);

        return manager.Object;
    }

    protected OpenIddictScopeManager<OpenIddictScope> CreateScopeManager(
        Action<Mock<OpenIddictScopeManager<OpenIddictScope>>>? configuration = null)
    {
        var manager = new Mock<OpenIddictScopeManager<OpenIddictScope>>(
            Mock.Of<IOpenIddictScopeCache<OpenIddictScope>>(),
            OutputHelper.ToLogger<OpenIddictScopeManager<OpenIddictScope>>(),
            Mock.Of<IOptionsMonitor<OpenIddictCoreOptions>>(),
            Mock.Of<IOpenIddictScopeStore<OpenIddictScope>>());

        configuration?.Invoke(manager);

        return manager.Object;
    }

    protected OpenIddictSessionManager<OpenIddictSession> CreateSessionManager(
        Action<Mock<OpenIddictSessionManager<OpenIddictSession>>>? configuration = null)
    {
        var manager = new Mock<OpenIddictSessionManager<OpenIddictSession>>(
            Mock.Of<IOpenIddictSessionCache<OpenIddictSession>>(),
            OutputHelper.ToLogger<OpenIddictSessionManager<OpenIddictSession>>(),
            Mock.Of<IOptionsMonitor<OpenIddictCoreOptions>>(),
            Mock.Of<IOpenIddictSessionStore<OpenIddictSession>>());

        configuration?.Invoke(manager);

        return manager.Object;
    }

    protected OpenIddictTokenManager<OpenIddictToken> CreateTokenManager(
        Action<Mock<OpenIddictTokenManager<OpenIddictToken>>>? configuration = null)
    {
        var manager = new Mock<OpenIddictTokenManager<OpenIddictToken>>(
            Mock.Of<IOpenIddictTokenCache<OpenIddictToken>>(),
            OutputHelper.ToLogger<OpenIddictTokenManager<OpenIddictToken>>(),
            Mock.Of<IOptionsMonitor<OpenIddictCoreOptions>>(),
            Mock.Of<IOpenIddictTokenStore<OpenIddictToken>>());

        configuration?.Invoke(manager);

        return manager.Object;
    }

    public class OpenIddictApplication;
    public class OpenIddictAuthorization;
    public class OpenIddictResource;
    public class OpenIddictScope;
    public class OpenIddictSession;
    public class OpenIddictToken;
}
