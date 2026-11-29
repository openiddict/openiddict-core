/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static OpenIddict.Client.OpenIddictClientEvents;
using static OpenIddict.Client.OpenIddictClientHandlers.Discovery;

namespace OpenIddict.Client.Tests;

public class OpenIddictClientHandlersDiscoveryTests
{
    public static TheoryData<string, string> FileEndpoints
    {
        get
        {
            var data = new TheoryData<string, string>();

            foreach (var metadata in new[]
            {
                Metadata.AuthorizationEndpoint,
                Metadata.DeviceAuthorizationEndpoint,
                Metadata.EndSessionEndpoint,
                Metadata.IntrospectionEndpoint,
                Metadata.JwksUri,
                Metadata.PushedAuthorizationRequestEndpoint,
                Metadata.RevocationEndpoint,
                Metadata.TokenEndpoint,
                Metadata.UserInfoEndpoint
            })
            {
                data.Add(metadata, "file://contoso.com/share/application.exe");
                data.Add(metadata, "file:///C:/Windows/System32/calc.exe");
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(FileEndpoints))]
    public async Task ExtractEndpoint_RejectsFileUri(string metadata, string endpoint)
    {
        // Arrange
        var context = CreateContext(new JsonObject { [metadata] = endpoint });

        // Act
        await CreateHandler(metadata).HandleAsync(context);

        // Assert
        Assert.True(context.IsRejected);
        Assert.Equal(Errors.ServerError, context.Error);
        Assert.Equal(SR.FormatID2100(metadata), context.ErrorDescription);
    }

    [Theory]
    [InlineData(Metadata.AuthorizationEndpoint)]
    [InlineData(Metadata.JwksUri)]
    [InlineData(Metadata.TokenEndpoint)]
    public async Task ExtractEndpoint_AcceptsHttpsUri(string metadata)
    {
        // Arrange
        var context = CreateContext(new JsonObject { [metadata] = "https://contoso.com/endpoint" });

        // Act
        await CreateHandler(metadata).HandleAsync(context);

        // Assert
        Assert.False(context.IsRejected);
    }

    [Theory]
    [InlineData("file://contoso.com/share/application.exe")]
    [InlineData("file:///C:/Windows/System32/calc.exe")]
    public async Task ExtractMtlsTokenEndpoint_IgnoresFileUri(string endpoint)
    {
        // Arrange
        var context = CreateContext(new JsonObject
        {
            [Metadata.MtlsEndpointAliases] = new JsonObject { [Metadata.TokenEndpoint] = endpoint }
        });

        // Act
        await new ExtractMtlsTokenEndpoint().HandleAsync(context);

        // Assert
        Assert.False(context.IsRejected);
        Assert.Null(context.Configuration.MtlsTokenEndpoint);
    }

    private static IOpenIddictClientHandler<HandleConfigurationResponseContext> CreateHandler(string metadata) => metadata switch
    {
        Metadata.AuthorizationEndpoint => new ExtractAuthorizationEndpoint(),
        Metadata.DeviceAuthorizationEndpoint => new ExtractDeviceAuthorizationEndpoint(),
        Metadata.EndSessionEndpoint => new ExtractEndSessionEndpoint(),
        Metadata.IntrospectionEndpoint => new ExtractIntrospectionEndpoint(),
        Metadata.JwksUri => new ExtractJsonWebKeySetEndpoint(),
        Metadata.PushedAuthorizationRequestEndpoint => new ExtractPushedAuthorizationEndpoint(),
        Metadata.RevocationEndpoint => new ExtractRevocationEndpoint(),
        Metadata.TokenEndpoint => new ExtractTokenEndpoint(),
        Metadata.UserInfoEndpoint => new ExtractUserInfoEndpoint(),

        _ => throw new ArgumentOutOfRangeException(nameof(metadata))
    };

    private static HandleConfigurationResponseContext CreateContext(JsonObject document) => new(new OpenIddictClientTransaction
    {
        CancellationToken = CancellationToken.None,
        Options = new OpenIddictClientOptions(),
        ServiceProvider = new ServiceCollection().BuildServiceProvider()
    })
    {
        Response = new OpenIddictResponse(document)
    };
}
