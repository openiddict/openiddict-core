/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace OpenIddict.Client.AspNetCore.Tests;

public class OpenIddictClientAspNetCoreForwarderTests
{
    [Fact]
    public async Task InitializeAsync_ThrowsAnExceptionForNullContext()
    {
        // Arrange
        var forwarder = new OpenIddictClientAspNetCoreForwarder();
        var scheme = CreateScheme();

        // Act and assert
        await Assert.ThrowsAsync<ArgumentNullException>(() => forwarder.InitializeAsync(scheme, null!));
    }

    [Fact]
    public async Task InitializeAsync_ThrowsAnExceptionForNullScheme()
    {
        // Arrange
        var forwarder = new OpenIddictClientAspNetCoreForwarder();
        var context = new DefaultHttpContext();

        // Act and assert
        await Assert.ThrowsAsync<ArgumentNullException>(() => forwarder.InitializeAsync(null!, context));
    }

    [Fact]
    public async Task AuthenticateAsync_ReturnsNoResultWhenTheClientHandlerReturnsNull()
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        service.Setup(service => service.AuthenticateAsync(
            It.IsAny<HttpContext>(), OpenIddictClientAspNetCoreDefaults.AuthenticationScheme))
            .Returns(Task.FromResult<AuthenticateResult>(null!));

        // Act
        var result = await forwarder.AuthenticateAsync();

        // Assert
        Assert.False(result.Succeeded);
        Assert.Null(result.Failure);
        service.Verify(service => service.AuthenticateAsync(
            It.IsAny<HttpContext>(), OpenIddictClientAspNetCoreDefaults.AuthenticationScheme), Times.Once);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("another-provider")]
    [InlineData("Provider")]
    public async Task AuthenticateAsync_ReturnsNoResultWhenTheProviderDoesNotMatch(string? provider)
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        var identity = provider is null ? new ClaimsIdentity() : new ClaimsIdentity(
            [new Claim(Claims.Private.ProviderName, provider)]);
        service.Setup(service => service.AuthenticateAsync(
            It.IsAny<HttpContext>(), OpenIddictClientAspNetCoreDefaults.AuthenticationScheme))
            .ReturnsAsync(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), "client")));

        // Act
        var result = await forwarder.AuthenticateAsync();

        // Assert
        Assert.False(result.Succeeded);
        Assert.Null(result.Failure);
    }

    [Fact]
    public async Task AuthenticateAsync_ReturnsTheClientResultWhenTheProviderMatches()
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(Claims.Private.ProviderName, "provider")]));
        var properties = new AuthenticationProperties();
        var ticket = new AuthenticationTicket(principal, properties, "client");
        service.Setup(service => service.AuthenticateAsync(
            It.IsAny<HttpContext>(), OpenIddictClientAspNetCoreDefaults.AuthenticationScheme))
            .ReturnsAsync(AuthenticateResult.Success(ticket));

        // Act
        var result = await forwarder.AuthenticateAsync();

        // Assert
        Assert.True(result.Succeeded);
        Assert.NotNull(result.Ticket);
        Assert.Same(principal, result.Principal);
        Assert.Same(properties, result.Properties);
        Assert.Equal("provider", result.Ticket.AuthenticationScheme);
    }

    [Fact]
    public async Task AuthenticateAsync_ReturnsTheClientFailureUnchanged()
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        var expected = AuthenticateResult.Fail(new InvalidOperationException("Failure."));
        service.Setup(service => service.AuthenticateAsync(
            It.IsAny<HttpContext>(), OpenIddictClientAspNetCoreDefaults.AuthenticationScheme))
            .ReturnsAsync(expected);

        // Act
        var result = await forwarder.AuthenticateAsync();

        // Assert
        Assert.Same(expected, result);
    }

    [Fact]
    public async Task AuthenticateAsync_PropagatesExceptionsThrownByTheClientHandler()
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        var exception = new InvalidOperationException("Failure.");
        service.Setup(service => service.AuthenticateAsync(
            It.IsAny<HttpContext>(), OpenIddictClientAspNetCoreDefaults.AuthenticationScheme))
            .ThrowsAsync(exception);

        // Act and assert
        Assert.Same(exception, await Assert.ThrowsAsync<InvalidOperationException>(() => forwarder.AuthenticateAsync()));
    }

    [Theory]
    [InlineData(Operation.Challenge, true)]
    [InlineData(Operation.Challenge, false)]
    [InlineData(Operation.Forbid, true)]
    [InlineData(Operation.Forbid, false)]
    [InlineData(Operation.SignOut, true)]
    [InlineData(Operation.SignOut, false)]
    public async Task Operation_ForwardsPropertiesAndTheProviderName(Operation operation, bool includeProperties)
    {
        // Arrange
        var (forwarder, service, context) = CreateForwarder();
        var properties = includeProperties ? new AuthenticationProperties(
            items: new Dictionary<string, string?>(StringComparer.Ordinal) { ["custom"] = "value" },
            parameters: new Dictionary<string, object?>(StringComparer.Ordinal) { ["parameter"] = "value" }) : null;
        AuthenticationProperties? forwardedProperties = null;
        string? forwardedScheme = null;

        service.Setup(service => service.ChallengeAsync(
            It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()))
            .Callback<HttpContext, string?, AuthenticationProperties?>((_, scheme, value) =>
            {
                forwardedScheme = scheme;
                forwardedProperties = value;
            }).Returns(Task.CompletedTask);
        service.Setup(service => service.ForbidAsync(
            It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()))
            .Callback<HttpContext, string?, AuthenticationProperties?>((_, scheme, value) =>
            {
                forwardedScheme = scheme;
                forwardedProperties = value;
            }).Returns(Task.CompletedTask);
        service.Setup(service => service.SignOutAsync(
            It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()))
            .Callback<HttpContext, string?, AuthenticationProperties?>((_, scheme, value) =>
            {
                forwardedScheme = scheme;
                forwardedProperties = value;
            }).Returns(Task.CompletedTask);

        // Act
        await InvokeAsync(forwarder, operation, properties);

        // Assert
        Assert.Equal(OpenIddictClientAspNetCoreDefaults.AuthenticationScheme, forwardedScheme);
        Assert.NotNull(forwardedProperties);
        Assert.Equal("provider", forwardedProperties.Items[OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.ProviderName]);
        Assert.NotSame(properties, forwardedProperties);

        if (properties is not null)
        {
            Assert.Equal("value", forwardedProperties.Items["custom"]);
            Assert.Same(properties.Parameters, forwardedProperties.Parameters);
            Assert.False(properties.Items.ContainsKey(OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.ProviderName));
        }
        else
        {
            Assert.Single(forwardedProperties.Items);
            Assert.Empty(forwardedProperties.Parameters);
        }

        switch (operation)
        {
            case Operation.Challenge:
                service.Verify(service => service.ChallengeAsync(context,
                    OpenIddictClientAspNetCoreDefaults.AuthenticationScheme,
                    It.IsAny<AuthenticationProperties?>()), Times.Once);
                service.Verify(service => service.ForbidAsync(It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()), Times.Never);
                service.Verify(service => service.SignOutAsync(It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()), Times.Never);
                break;

            case Operation.Forbid:
                service.Verify(service => service.ForbidAsync(context,
                    OpenIddictClientAspNetCoreDefaults.AuthenticationScheme,
                    It.IsAny<AuthenticationProperties?>()), Times.Once);
                service.Verify(service => service.ChallengeAsync(It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()), Times.Never);
                service.Verify(service => service.SignOutAsync(It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()), Times.Never);
                break;

            case Operation.SignOut:
                service.Verify(service => service.SignOutAsync(context,
                    OpenIddictClientAspNetCoreDefaults.AuthenticationScheme,
                    It.IsAny<AuthenticationProperties?>()), Times.Once);
                service.Verify(service => service.ChallengeAsync(It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()), Times.Never);
                service.Verify(service => service.ForbidAsync(It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>()), Times.Never);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(operation));
        }
    }

    [Theory]
    [InlineData(Operation.Challenge, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.Issuer)]
    [InlineData(Operation.Challenge, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.ProviderName)]
    [InlineData(Operation.Challenge, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.RegistrationId)]
    [InlineData(Operation.Forbid, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.Issuer)]
    [InlineData(Operation.Forbid, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.ProviderName)]
    [InlineData(Operation.Forbid, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.RegistrationId)]
    [InlineData(Operation.SignOut, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.Issuer)]
    [InlineData(Operation.SignOut, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.ProviderName)]
    [InlineData(Operation.SignOut, OpenIddict.Client.AspNetCore.OpenIddictClientAspNetCoreConstants.Properties.RegistrationId)]
    public async Task Operation_ThrowsWhenClientRegistrationInformationIsPresent(Operation operation, string key)
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        var properties = new AuthenticationProperties(items:
            new Dictionary<string, string?>(StringComparer.Ordinal) { [key] = "value" });

        // Act and assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => InvokeAsync(forwarder, operation, properties));
        Assert.Equal(SR.GetResourceString(SR.ID0417), exception.Message);
        Assert.Empty(service.Invocations);
    }

    [Theory]
    [InlineData(Operation.Challenge)]
    [InlineData(Operation.Forbid)]
    [InlineData(Operation.SignOut)]
    public async Task Operation_PropagatesExceptionsThrownByTheClientHandler(Operation operation)
    {
        // Arrange
        var (forwarder, service, _) = CreateForwarder();
        var exception = new InvalidOperationException("Failure.");
        service.Setup(service => service.ChallengeAsync(
            It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>())).ThrowsAsync(exception);
        service.Setup(service => service.ForbidAsync(
            It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>())).ThrowsAsync(exception);
        service.Setup(service => service.SignOutAsync(
            It.IsAny<HttpContext>(), It.IsAny<string?>(), It.IsAny<AuthenticationProperties?>())).ThrowsAsync(exception);

        // Act and assert
        Assert.Same(exception, await Assert.ThrowsAsync<InvalidOperationException>(() => InvokeAsync(forwarder, operation, null)));
    }

    private static async Task InvokeAsync(
        OpenIddictClientAspNetCoreForwarder forwarder, Operation operation, AuthenticationProperties? properties)
    {
        switch (operation)
        {
            case Operation.Challenge:
                await forwarder.ChallengeAsync(properties);
                break;

            case Operation.Forbid:
                await forwarder.ForbidAsync(properties);
                break;

            case Operation.SignOut:
                await forwarder.SignOutAsync(properties);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(operation));
        }
    }

    private static (OpenIddictClientAspNetCoreForwarder Forwarder, Mock<IAuthenticationService> Service, HttpContext Context)
        CreateForwarder()
    {
        var service = new Mock<IAuthenticationService>();
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection()
                .AddSingleton(service.Object)
                .BuildServiceProvider()
        };
        var forwarder = new OpenIddictClientAspNetCoreForwarder();
        forwarder.InitializeAsync(CreateScheme(), context).GetAwaiter().GetResult();

        return (forwarder, service, context);
    }

    private static AuthenticationScheme CreateScheme()
        => new("provider", displayName: "Provider", handlerType: typeof(OpenIddictClientAspNetCoreForwarder));

    public enum Operation
    {
        Challenge,
        Forbid,
        SignOut
    }
}
