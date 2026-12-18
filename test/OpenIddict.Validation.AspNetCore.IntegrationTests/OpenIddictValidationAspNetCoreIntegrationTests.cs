/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenIddict.Validation.IntegrationTests;
using Xunit;
using Xunit.Abstractions;
using static OpenIddict.Validation.OpenIddictValidationEvents;
using static OpenIddict.Validation.OpenIddictValidationHandlers.Protection;

namespace OpenIddict.Validation.AspNetCore.IntegrationTests;

public class OpenIddictValidationAspNetCoreIntegrationTests : OpenIddictValidationIntegrationTests
{
    public OpenIddictValidationAspNetCoreIntegrationTests(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_DisabledBearerMethodsAreNotReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.UseAspNetCore()
                   .DisableAccessTokenExtractionFromBodyForm()
                   .DisableAccessTokenExtractionFromQueryString();
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal([BearerMethods.Header], (ImmutableArray<string?>?) response[Metadata.BearerMethodsSupported]);
    }

    [Theory]
    [InlineData("/.well-known/jwks")]
    [InlineData("/.well-known/oauth-protected-resource")]
    public async Task ProcessRequest_RejectsInsecureHttpRequests(string uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks")
                   .SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.UseAspNetCore()
                   .Configure(options => options.DisableTransportSecurityRequirement = false);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync(uri);

        // Assert
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2083), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2083), response.ErrorUri);
    }

    [Theory]
    [InlineData("/.well-known/jwks")]
    [InlineData("/.well-known/oauth-protected-resource")]
    public async Task ProcessRequest_RejectsRequestsWithoutHostHeader(string uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks")
                   .SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            // Note: the Host header is always required, even if the issuer and resource are explicitly set.
            options.SetIssuer("https://fabrikam.com/")
                   .SetResource("https://api.fabrikam.com/");

            options.AddEventHandler<ProcessRequestContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Transaction.GetHttpRequest()!.Host = default;

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(int.MinValue);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync(uri);

        // Assert
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.FormatID2081("Host"), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2081), response.ErrorUri);
    }

    [Fact]
    public async Task ProcessJsonResponse_JsonResponseIsIndentedByDefault()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.HttpClient.GetStringAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Contains("\n", response, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProcessJsonResponse_JsonResponseIndentationCanBeSuppressed()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.UseAspNetCore().SuppressJsonResponseIndentation();
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.HttpClient.GetStringAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.DoesNotContain("\n", response, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProcessAuthentication_CreationDateIsMappedToIssuedUtc()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("access_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.AccessToken], context.ValidTokenTypes);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.AccessToken)
                        .SetClaim(Claims.Subject, "Bob le Magnifique")
                        .SetCreationDate(new DateTimeOffset(2020, 01, 01, 00, 00, 00, TimeSpan.Zero));

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate/properties", new OpenIddictRequest
        {
            AccessToken = "access_token"
        });

        // Assert
        var properties = new AuthenticationProperties(response.GetParameters()
            .ToDictionary(parameter => parameter.Key, parameter => (string?) parameter.Value, StringComparer.Ordinal));

        Assert.Equal(new DateTimeOffset(2020, 01, 01, 00, 00, 00, TimeSpan.Zero), properties.IssuedUtc);
    }

    [Fact]
    public async Task ProcessAuthentication_ExpirationDateIsMappedToIssuedUtc()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.AddEventHandler<ValidateTokenContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    Assert.Equal("access_token", context.Token);
                    Assert.Equal([TokenTypeIdentifiers.AccessToken], context.ValidTokenTypes);

                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
                        .SetTokenType(TokenTypeIdentifiers.AccessToken)
                        .SetExpirationDate(new DateTimeOffset(2120, 01, 01, 00, 00, 00, TimeSpan.Zero));

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(ValidateIdentityModelToken.Descriptor.Order - 500);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate/properties", new OpenIddictRequest
        {
            AccessToken = "access_token"
        });

        // Assert
        var properties = new AuthenticationProperties(response.GetParameters()
            .ToDictionary(parameter => parameter.Key, parameter => (string?) parameter.Value, StringComparer.Ordinal));

        Assert.Equal(new DateTimeOffset(2120, 01, 01, 00, 00, 00, TimeSpan.Zero), properties.ExpiresUtc);
    }

    protected override async ValueTask<OpenIddictValidationIntegrationTestServer> CreateServerAsync(
        Action<OpenIddictValidationBuilder>? configuration = null)
    {
        var builder = new HostBuilder();
        builder.UseEnvironment("Testing");

        builder.ConfigureLogging(options => options.AddXUnit(OutputHelper));

        builder.ConfigureServices(ConfigureServices);
        builder.ConfigureServices(services =>
        {
            services.AddOpenIddict()
                .AddValidation(options =>
                {
                    // Note: the TestServer used by the integration tests doesn't support HTTPS.
                    options.UseAspNetCore()
                           .DisableTransportSecurityRequirement();

                    configuration?.Invoke(options);
                });
        });

        builder.ConfigureWebHost(options =>
        {
            options.UseTestServer();
            options.Configure(ConfigurePipeline);
        });

        var host = await builder.StartAsync();

        return new OpenIddictValidationAspNetCoreIntegrationTestServer(host);

        void ConfigurePipeline(IApplicationBuilder app)
        {
            app.Use(next => async context =>
            {
                await next(context);

                var feature = context.Features.Get<OpenIddictValidationAspNetCoreFeature>();
                var response = feature?.Transaction?.GetProperty<object>("custom_response");
                if (response is not null)
                {
                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync(JsonSerializer.Serialize(response));
                }
            });

            app.UseAuthentication();

            app.Use(next => async context =>
            {
                if (context.Request.Path == "/authenticate")
                {
                    var result = await context.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                    if (result?.Principal is null)
                    {
                        await context.ChallengeAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                        return;
                    }

                    var claims = result.Principal.Claims.GroupBy(claim => claim.Type, StringComparer.Ordinal)
                        .Select(group => KeyValuePair.Create(group.Key, group.Select(claim => claim.Value).ToImmutableArray<string?>()));

                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync(JsonSerializer.Serialize(new OpenIddictResponse(claims)));
                    return;
                }

                if (context.Request.Path == "/authenticate/properties")
                {
                    var result = await context.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                    if (result?.Properties is null)
                    {
                        return;
                    }

                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync(JsonSerializer.Serialize(new OpenIddictResponse(result.Properties.Items)));
                    return;
                }

                if (context.Request.Path == "/challenge")
                {
                    await context.ChallengeAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                    return;
                }

                await next(context);
            });

            app.Run(context =>
            {
                context.Response.ContentType = "application/json";
                return context.Response.WriteAsync(JsonSerializer.Serialize(new
                {
                    name = "Bob le Magnifique"
                }));
            });
        }
    }
}
