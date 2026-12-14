/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static OpenIddict.Client.OpenIddictClientEvents;

namespace OpenIddict.Client.SystemIntegration.Tests;

public class OpenIddictClientSystemIntegrationHandlersTests
{
    [Theory]
    [InlineData("http://LOCALHOST:45678/CALLBACK/?a=1#fragment", true)]
    [InlineData("http://localhost:45678/callback//", false)]
    [InlineData("https://localhost:45678/callback", false)]
    [InlineData("http://other.example.com:45678/callback", false)]
    public async Task InferEndpointTypeFromDynamicAddress_IgnoresPortButComparesOtherUriComponents(string address, bool matches)
    {
        var options = new OpenIddictClientOptions();
        options.RedirectionEndpointUris.Add(new Uri("http://localhost/callback"));
        var context = new ProcessRequestContext(new OpenIddictClientTransaction
        {
            CancellationToken = CancellationToken.None,
            Options = options,
            BaseUri = new Uri("http://localhost/"),
            RequestUri = new Uri(address),
            ServiceProvider = new ServiceCollection().BuildServiceProvider()
        });

        await new OpenIddictClientSystemIntegrationHandlers.InferEndpointTypeFromDynamicAddress().HandleAsync(context);

        Assert.Equal(matches ? OpenIddictClientEndpointType.Redirection : OpenIddictClientEndpointType.Unknown, context.EndpointType);
    }

    [Theory]
    [InlineData("file://contoso.com/share/application.exe")]
    [InlineData("file:///C:/Windows/System32/calc.exe")]
    [InlineData("ms-settings:privacy")]
    [InlineData("custom-scheme:payload")]
    public async Task LaunchSystemBrowser_AuthorizationRequest_ThrowsAnExceptionForNonHttpEndpoint(string endpoint)
    {
        // Arrange
        var context = new ApplyAuthorizationRequestContext(CreateTransaction())
        {
            AuthorizationEndpoint = endpoint,
            Request = new OpenIddictRequest { ClientId = "Fabrikam" }
        };

        var handler = new OpenIddictClientSystemIntegrationHandlers.Authentication.LaunchSystemBrowser();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () => await handler.HandleAsync(context));
        Assert.Equal(SR.FormatID0525(Metadata.AuthorizationEndpoint), exception.Message);
        Assert.False(context.IsRequestHandled);
    }

    [Theory]
    [InlineData("file://contoso.com/share/application.exe")]
    [InlineData("file:///C:/Windows/System32/calc.exe")]
    [InlineData("ms-settings:privacy")]
    [InlineData("custom-scheme:payload")]
    public async Task LaunchSystemBrowser_EndSessionRequest_ThrowsAnExceptionForNonHttpEndpoint(string endpoint)
    {
        // Arrange
        var context = new ApplyEndSessionRequestContext(CreateTransaction())
        {
            EndSessionEndpoint = endpoint,
            Request = new OpenIddictRequest { ClientId = "Fabrikam" }
        };

        var handler = new OpenIddictClientSystemIntegrationHandlers.Session.LaunchSystemBrowser();

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () => await handler.HandleAsync(context));
        Assert.Equal(SR.FormatID0525(Metadata.EndSessionEndpoint), exception.Message);
        Assert.False(context.IsRequestHandled);
    }

    private static OpenIddictClientTransaction CreateTransaction() => new()
    {
        CancellationToken = CancellationToken.None,
        Options = new OpenIddictClientOptions(),
        ServiceProvider = new ServiceCollection().BuildServiceProvider()
    };
}
