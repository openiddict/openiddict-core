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
