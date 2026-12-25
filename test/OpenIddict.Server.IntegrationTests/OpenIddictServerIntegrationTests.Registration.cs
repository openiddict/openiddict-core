/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Buffers.Text;
using System.Collections.Immutable;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using OpenIddict.Core;
using Xunit;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace OpenIddict.Server.IntegrationTests;

public abstract partial class OpenIddictServerIntegrationTests
{
    private const string RegistrationEndpoint = "/connect/register";
    private const string RegistrationManagementEndpoint = "/connect/register/manage";
    private const string RegisteredApplicationId = "3E228451-1555-46F7-A471-951EFBA23A56";
    private const string RegisteredClientId = "Fabrikam";
    private const string RegistrationAccessToken = "8xLOxBtZp8";

    [Fact]
    public async Task RegistrationEndpoint_IsNotAdvertisedByDefault()
    {
        // Arrange
        await using var server = await CreateServerAsync();
        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/openid-configuration");

        // Assert
        Assert.Null(response[Metadata.RegistrationEndpoint]);
    }

    [Fact]
    public async Task RegistrationEndpoint_IsAdvertisedWhenEnabled()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/openid-configuration");

        // Assert
        Assert.Equal("http://localhost/connect/register", (string?) response[Metadata.RegistrationEndpoint]);
    }

    [Theory]
    [InlineData(nameof(HttpMethod.Delete))]
    [InlineData(nameof(HttpMethod.Get))]
    [InlineData(nameof(HttpMethod.Put))]
    public async Task ExtractRegistrationRequest_UnexpectedMethodReturnsAnError(string method)
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(new HttpMethod(method), RegistrationEndpoint);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2084), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2084), response.ErrorUri);
    }

    [Fact]
    public async Task ExtractRegistrationRequest_MissingContentTypeReturnsAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.FormatID2081("Content-Type"), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2081), response.ErrorUri);
    }

    [Fact]
    public async Task ExtractRegistrationRequest_UnsupportedContentTypeReturnsAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint,
            payload: "redirect_uris=https%3A%2F%2Fwww.fabrikam.com%2Fpath", type: "application/x-www-form-urlencoded");

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.FormatID2082("Content-Type"), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2082), response.ErrorUri);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("\"value\"")]
    [InlineData("{")]
    public async Task ExtractRegistrationRequest_InvalidJsonPayloadReturnsAnError(string payload)
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, payload);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2220), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2220), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_MissingRedirectUrisCauseAnErrorForAuthorizationCodeClients()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.ClientName] = "Fabrikam"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRedirectUri, response.Error);
        Assert.Equal(SR.FormatID2029(Parameters.RedirectUris), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2029), response.ErrorUri);
    }

    [Theory]
    [InlineData("/path")]
    [InlineData("https://www.fabrikam.com/path#fragment")]
    [InlineData("https://www.fabrikam.com/path?iss=https://www.contoso.com/")]
    public async Task ValidateRegistrationRequest_InvalidRedirectUrisCauseAnError(string uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray(uri)
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRedirectUri, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.RedirectUris), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);
    }

    [Theory]
    [InlineData(Parameters.BackchannelLogoutUri)]
    [InlineData(Parameters.ClientUri)]
    [InlineData(Parameters.LogoUri)]
    [InlineData(Parameters.PolicyUri)]
    [InlineData(Parameters.TosUri)]
    public async Task ValidateRegistrationRequest_InvalidUriParametersCauseAnError(string parameter)
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path"),
            [parameter] = "/relative"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2052(parameter), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_UnsupportedGrantTypeCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray("urn:ietf:params:oauth:grant-type:unsupported")
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2032(Parameters.GrantTypes), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2032), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_UnsupportedResponseTypeCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path"),
            [Parameters.ResponseTypes] = new JsonArray("unsupported")
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2032(Parameters.ResponseTypes), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2032), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_ResponseTypesInconsistentWithGrantTypesCauseAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.ResponseTypes] = new JsonArray(ResponseTypes.Code)
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2219(Parameters.ResponseTypes, Parameters.GrantTypes), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2219), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_UnsupportedTokenEndpointAuthenticationMethodCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path"),
            [Parameters.TokenEndpointAuthMethod] = "unsupported_method"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2032(Parameters.TokenEndpointAuthMethod), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2032), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_PublicClientCredentialsClientCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.None
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2219(Parameters.TokenEndpointAuthMethod, Parameters.GrantTypes), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2219), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_JwksAndJwksUriCauseAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.Jwks] = CreateJsonWebKeySet(includePrivateParameters: false),
            [Parameters.JwksUri] = "https://www.fabrikam.com/jwks"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2218(Parameters.Jwks, Parameters.JwksUri), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2218), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_JwksUriCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.JwksUri] = "https://www.fabrikam.com/jwks"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2028(Parameters.JwksUri), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2028), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_SymmetricJsonWebKeysCauseAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [Parameters.Jwks] = new JsonObject
            {
                ["keys"] = new JsonArray(new JsonObject
                {
                    ["kty"] = "oct",
                    ["k"] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(256 / 8))
                })
            }
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.Jwks), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_PrivateJsonWebKeysCauseAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [Parameters.Jwks] = CreateJsonWebKeySet(includePrivateParameters: true)
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.Jwks), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_PrivateKeyJwtWithoutJwksCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2037(Parameters.TokenEndpointAuthMethod, Parameters.Jwks), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2037), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_UnsupportedApplicationTypeCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path"),
            [Parameters.ApplicationType] = "unsupported"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2032(Parameters.ApplicationType), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2032), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationRequest_InvalidClientNameCultureCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => options.SetRegistrationEndpointUris(RegistrationEndpoint));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path"),
            [Parameters.ClientName + "#invalid culture"] = "Fabrikam"
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.ClientName + "#invalid culture"), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);
    }

    [Theory]
    [InlineData("custom_error", null, null)]
    [InlineData("custom_error", "custom_description", null)]
    [InlineData("custom_error", "custom_description", "custom_uri")]
    [InlineData(null, "custom_description", null)]
    [InlineData(null, "custom_description", "custom_uri")]
    [InlineData(null, null, "custom_uri")]
    [InlineData(null, null, null)]
    public async Task ValidateRegistrationRequest_AllowsRejectingRequest(string? error, string? description, string? uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint);

            options.AddEventHandler<ValidateRegistrationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Reject(error, description, uri);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (_, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path")
        }.ToJsonString());

        // Assert
        Assert.Equal(error ?? Errors.InvalidRequest, response.Error);
        Assert.Equal(description, response.ErrorDescription);
        Assert.Equal(uri, response.ErrorUri);
    }

    [Fact]
    public async Task HandleRegistrationRequest_ConfidentialClientIsCorrectlyRegistered()
    {
        // Arrange
        OpenIddictApplicationDescriptor? descriptor = null;

        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint);
            options.Services.AddSingleton(CreateRegistrationApplicationManager(value => descriptor = value));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.ClientName] = "Fabrikam",
            [Parameters.ClientName + "#fr-FR"] = "Fabrikam (FR)",
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path"),
            [Parameters.ClientUri] = "https://www.fabrikam.com/",
            [Parameters.Contacts] = new JsonArray("contact@fabrikam.com")
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.False(string.IsNullOrEmpty((string?) response[Parameters.ClientId]));
        Assert.False(string.IsNullOrEmpty((string?) response[Parameters.ClientSecret]));
        Assert.Equal(0, (long?) response[Parameters.ClientSecretExpiresAt]);
        Assert.NotNull((long?) response[Parameters.ClientIdIssuedAt]);
        Assert.Equal("Fabrikam", (string?) response[Parameters.ClientName]);
        Assert.Equal("Fabrikam (FR)", (string?) response[Parameters.ClientName + "#fr-FR"]);
        Assert.Equal(ApplicationTypes.Web, (string?) response[Parameters.ApplicationType]);
        Assert.Equal(ClientAuthenticationMethods.ClientSecretBasic, (string?) response[Parameters.TokenEndpointAuthMethod]);
        Assert.Equal("https://www.fabrikam.com/", (string?) response[Parameters.ClientUri]);
        Assert.Equal<string?>(["contact@fabrikam.com"], ((ImmutableArray<string?>?) response[Parameters.Contacts])!.Value, StringComparer.Ordinal);
        Assert.Equal<string?>(["https://www.fabrikam.com/path"], ((ImmutableArray<string?>?) response[Parameters.RedirectUris])!.Value, StringComparer.Ordinal);
        Assert.Equal<string?>([GrantTypes.AuthorizationCode], ((ImmutableArray<string?>?) response[Parameters.GrantTypes])!.Value, StringComparer.Ordinal);
        Assert.Equal<string?>([ResponseTypes.Code], ((ImmutableArray<string?>?) response[Parameters.ResponseTypes])!.Value, StringComparer.Ordinal);
        Assert.Null(response[Parameters.RegistrationAccessToken]);
        Assert.Null(response[Parameters.RegistrationClientUri]);

        Assert.NotNull(descriptor);
        Assert.Equal((string?) response[Parameters.ClientId], descriptor.ClientId);
        Assert.Equal((string?) response[Parameters.ClientSecret], descriptor.ClientSecret);
        Assert.Equal(ClientTypes.Confidential, descriptor.ClientType);
        Assert.Equal(ApplicationTypes.Web, descriptor.ApplicationType);
        Assert.Equal("Fabrikam", descriptor.DisplayName);
        Assert.Equal("Fabrikam (FR)", descriptor.DisplayNames[CultureInfo.GetCultureInfo("fr-FR")]);
        Assert.Contains(new Uri("https://www.fabrikam.com/path"), descriptor.RedirectUris);
        Assert.Contains(Permissions.Endpoints.Authorization, descriptor.Permissions);
        Assert.Contains(Permissions.Endpoints.Token, descriptor.Permissions);
        Assert.Contains(Permissions.GrantTypes.AuthorizationCode, descriptor.Permissions);
        Assert.Contains(Permissions.ResponseTypes.Code, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, descriptor.Permissions);
        Assert.DoesNotContain(Requirements.Features.ProofKeyForCodeExchange, descriptor.Requirements);
        Assert.Equal("https://www.fabrikam.com/", descriptor.Properties[Parameters.ClientUri].GetString());
        Assert.Equal(JsonValueKind.Array, descriptor.Properties[Parameters.Contacts].ValueKind);
    }

    [Fact]
    public async Task HandleRegistrationRequest_PublicClientIsCorrectlyRegistered()
    {
        // Arrange
        OpenIddictApplicationDescriptor? descriptor = null;

        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint);
            options.Services.AddSingleton(CreateRegistrationApplicationManager(value => descriptor = value));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.ApplicationType] = ApplicationTypes.Native,
            [Parameters.RedirectUris] = new JsonArray("com.fabrikam.app:/callback"),
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken),
            [Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.None
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.False(string.IsNullOrEmpty((string?) response[Parameters.ClientId]));
        Assert.Null(response[Parameters.ClientSecret]);
        Assert.Null(response[Parameters.ClientSecretExpiresAt]);
        Assert.Equal(ClientAuthenticationMethods.None, (string?) response[Parameters.TokenEndpointAuthMethod]);
        Assert.Equal<string?>([GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            ((ImmutableArray<string?>?) response[Parameters.GrantTypes])!.Value, StringComparer.Ordinal);

        Assert.NotNull(descriptor);
        Assert.Null(descriptor.ClientSecret);
        Assert.Equal(ClientTypes.Public, descriptor.ClientType);
        Assert.Equal(ApplicationTypes.Native, descriptor.ApplicationType);
        Assert.Contains(Permissions.GrantTypes.RefreshToken, descriptor.Permissions);
        Assert.Contains(Requirements.Features.ProofKeyForCodeExchange, descriptor.Requirements);
    }

    [Fact]
    public async Task HandleRegistrationRequest_PrivateKeyJwtClientIsCorrectlyRegistered()
    {
        // Arrange
        OpenIddictApplicationDescriptor? descriptor = null;

        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint);
            options.Services.AddSingleton(CreateRegistrationApplicationManager(value => descriptor = value));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [Parameters.Jwks] = CreateJsonWebKeySet(includePrivateParameters: false)
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.Null(response[Parameters.ClientSecret]);
        Assert.Null(response[Parameters.ResponseTypes]);
        Assert.Equal(ClientAuthenticationMethods.PrivateKeyJwt, (string?) response[Parameters.TokenEndpointAuthMethod]);
        Assert.NotNull(response[Parameters.Jwks]);

        Assert.NotNull(descriptor);
        Assert.Equal(ClientTypes.Confidential, descriptor.ClientType);
        Assert.NotNull(descriptor.JsonWebKeySet);
        Assert.Single(descriptor.JsonWebKeySet.Keys);
        Assert.Contains(Permissions.GrantTypes.ClientCredentials, descriptor.Permissions);
        Assert.Contains(Permissions.Endpoints.Token, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.Endpoints.Authorization, descriptor.Permissions);
    }

    [Fact]
    public async Task HandleRegistrationRequest_RegistrationAccessTokenIsReturnedWhenManagementEndpointIsEnabled()
    {
        // Arrange
        OpenIddictTokenDescriptor? token = null;

        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint)
                   .SetRegistrationManagementEndpointUris(RegistrationManagementEndpoint);

            options.Services.AddSingleton(CreateRegistrationApplicationManager());
            options.Services.AddSingleton(CreateTokenManager(mock =>
            {
                mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictTokenDescriptor>(), It.IsAny<CancellationToken>()))
                    .Callback<OpenIddictTokenDescriptor, CancellationToken>((descriptor, _) => token = descriptor)
                    .ReturnsAsync(new OpenIddictToken());
            }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path")
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.False(string.IsNullOrEmpty((string?) response[Parameters.RegistrationAccessToken]));
        Assert.Equal("http://localhost/connect/register/manage?client_id=" + Uri.EscapeDataString((string) response[Parameters.ClientId]!),
            (string?) response[Parameters.RegistrationClientUri]);

        Assert.NotNull(token);
        Assert.Equal((string?) response[Parameters.RegistrationAccessToken], token.ReferenceId);
        Assert.Equal(RegisteredApplicationId, token.ApplicationId);
        Assert.Equal(Statuses.Valid, token.Status);
        Assert.Equal(TokenTypeIdentifiers.Private.RegistrationAccessToken, token.Type);
    }

    [Fact]
    public async Task HandleRegistrationRequest_ApplicationValidationErrorsAreReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint);
            options.Services.AddSingleton(CreateApplicationManager(mock =>
            {
                mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictApplicationDescriptor>(), It.IsAny<CancellationToken>()))
                    .ThrowsAsync(new OpenIddictExceptions.ValidationException("The application is invalid.",
                        [new ValidationResult("The redirect URI is not allowed.")]));
            }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path")
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal("The redirect URI is not allowed.", response.ErrorDescription);
    }

    [Fact]
    public async Task HandleRegistrationRequest_AllowsAddingCustomMetadata()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetRegistrationEndpointUris(RegistrationEndpoint);
            options.Services.AddSingleton(CreateRegistrationApplicationManager());

            options.AddEventHandler<HandleRegistrationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Metadata["custom_parameter"] = "custom_value";
                    context.Metadata[Parameters.ClientName] = "Contoso";

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Post, RegistrationEndpoint, new JsonObject
        {
            [Parameters.ClientName] = "Fabrikam",
            [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path")
        }.ToJsonString());

        // Assert
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.Equal("custom_value", (string?) response["custom_parameter"]);
        Assert.Equal("Contoso", (string?) response[Parameters.ClientName]);
    }

    [Theory]
    [InlineData("PATCH")]
    [InlineData(nameof(HttpMethod.Post))]
    public async Task ExtractRegistrationManagementRequest_UnexpectedMethodReturnsAnError(string method)
    {
        // Arrange
        await using var server = await CreateServerAsync(ConfigureRegistrationManagement);
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(new HttpMethod(method),
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2084), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2084), response.ErrorUri);
    }

    [Fact]
    public async Task ValidateRegistrationManagementRequest_MissingRegistrationAccessTokenCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(ConfigureRegistrationManagement);
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Get,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId);

        // Assert
        // Note: as required by RFC 6750, the error details are not returned when no token was specified.
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Empty(response.GetParameters());
    }

    [Fact]
    public async Task ValidateRegistrationManagementRequest_MissingClientIdCausesAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(ConfigureRegistrationManagement);
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Get,
            RegistrationManagementEndpoint, token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.FormatID2029(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2029), response.ErrorUri);
    }

    [Theory]
    [InlineData("unknown_token", RegisteredClientId, Statuses.Valid)]
    [InlineData(RegistrationAccessToken, "Contoso", Statuses.Valid)]
    [InlineData(RegistrationAccessToken, RegisteredClientId, Statuses.Revoked)]
    public async Task ValidateRegistrationManagementRequest_InvalidRegistrationAccessTokenCausesAnError(
        string token, string identifier, string status)
    {
        // Arrange
        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options, status: status));
        await using var client = await server.CreateClientAsync();

        // Act
        var (code, response) = await client.SendJsonAsync(HttpMethod.Get,
            RegistrationManagementEndpoint + "?client_id=" + identifier, token: token);

        // Assert
        Assert.Equal(HttpStatusCode.Unauthorized, code);
        Assert.Equal(Errors.InvalidToken, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2004), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2004), response.ErrorUri);
    }

    [Fact]
    public async Task HandleRegistrationManagementRequest_ReadReturnsClientInformation()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Get,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(RegisteredClientId, (string?) response[Parameters.ClientId]);
        Assert.Equal("Fabrikam", (string?) response[Parameters.ClientName]);
        Assert.Equal(RegistrationAccessToken, (string?) response[Parameters.RegistrationAccessToken]);
        Assert.Equal("http://localhost/connect/register/manage?client_id=" + RegisteredClientId,
            (string?) response[Parameters.RegistrationClientUri]);
        Assert.Equal<string?>(["https://www.fabrikam.com/path"], ((ImmutableArray<string?>?) response[Parameters.RedirectUris])!.Value, StringComparer.Ordinal);
        Assert.Equal<string?>([GrantTypes.AuthorizationCode], ((ImmutableArray<string?>?) response[Parameters.GrantTypes])!.Value, StringComparer.Ordinal);
        Assert.Equal(ClientAuthenticationMethods.ClientSecretBasic, (string?) response[Parameters.TokenEndpointAuthMethod]);

        // Note: client secrets are never returned once the client has been registered.
        Assert.Null(response[Parameters.ClientSecret]);
    }

    [Fact]
    public async Task HandleRegistrationManagementRequest_UpdateReplacesClientMetadata()
    {
        // Arrange
        OpenIddictApplicationDescriptor? descriptor = null;

        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options,
            configuration: mock => mock.Setup(manager => manager.UpdateAsync(It.IsAny<OpenIddictApplication>(),
                It.IsAny<OpenIddictApplicationDescriptor>(), It.IsAny<CancellationToken>()))
                .Callback<OpenIddictApplication, OpenIddictApplicationDescriptor, CancellationToken>(
                    (_, value, _) => descriptor = value)
                .Returns(ValueTask.CompletedTask)));

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Put,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, new JsonObject
            {
                [Parameters.ClientId] = RegisteredClientId,
                [Parameters.ClientName] = "Contoso",
                [Parameters.RedirectUris] = new JsonArray("https://www.contoso.com/path"),
                [Parameters.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken)
            }.ToJsonString(), token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(RegisteredClientId, (string?) response[Parameters.ClientId]);
        Assert.Equal("Contoso", (string?) response[Parameters.ClientName]);
        Assert.Equal<string?>(["https://www.contoso.com/path"], ((ImmutableArray<string?>?) response[Parameters.RedirectUris])!.Value, StringComparer.Ordinal);

        Assert.NotNull(descriptor);
        Assert.Equal(RegisteredClientId, descriptor.ClientId);
        Assert.Equal("Contoso", descriptor.DisplayName);
        Assert.Equal(new Uri("https://www.contoso.com/path"), Assert.Single(descriptor.RedirectUris));
        Assert.Contains(Permissions.GrantTypes.RefreshToken, descriptor.Permissions);
    }

    [Fact]
    public async Task HandleRegistrationManagementRequest_UpdateWithMismatchingClientIdReturnsAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Put,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, new JsonObject
            {
                [Parameters.ClientId] = "Contoso",
                [Parameters.RedirectUris] = new JsonArray("https://www.contoso.com/path")
            }.ToJsonString(), token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.FormatID2221(Parameters.ClientId), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2221), response.ErrorUri);
    }

    [Fact]
    public async Task HandleRegistrationManagementRequest_UpdateWithInvalidMetadataReturnsAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Put,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, new JsonObject
            {
                [Parameters.ClientId] = RegisteredClientId,
                [Parameters.RedirectUris] = new JsonArray("/relative")
            }.ToJsonString(), token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidRedirectUri, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.RedirectUris), response.ErrorDescription);
    }

    [Fact]
    public async Task HandleRegistrationManagementRequest_UpdateWithInvalidClientSecretReturnsAnError()
    {
        // Arrange
        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options));
        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Put,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, new JsonObject
            {
                [Parameters.ClientId] = RegisteredClientId,
                [Parameters.ClientSecret] = "invalid_secret",
                [Parameters.RedirectUris] = new JsonArray("https://www.fabrikam.com/path")
            }.ToJsonString(), token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidClientMetadata, response.Error);
        Assert.Equal(SR.FormatID2052(Parameters.ClientSecret), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2052), response.ErrorUri);
    }

    [Fact]
    public async Task HandleRegistrationManagementRequest_DeleteRemovesTheApplication()
    {
        // Arrange
        var deleted = false;

        await using var server = await CreateServerAsync(options => ConfigureRegistrationManagement(options,
            configuration: mock => mock.Setup(manager => manager.DeleteAsync(It.IsAny<OpenIddictApplication>(), It.IsAny<CancellationToken>()))
                .Callback(() => deleted = true)
                .Returns(ValueTask.CompletedTask)));

        await using var client = await server.CreateClientAsync();

        // Act
        var (status, response) = await client.SendJsonAsync(HttpMethod.Delete,
            RegistrationManagementEndpoint + "?client_id=" + RegisteredClientId, token: RegistrationAccessToken);

        // Assert
        Assert.Equal(HttpStatusCode.NoContent, status);
        Assert.Equal(0, response.Count);
        Assert.True(deleted);
    }

    private OpenIddictApplicationManager<OpenIddictApplication> CreateRegistrationApplicationManager(
        Action<OpenIddictApplicationDescriptor>? callback = null)
        => CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.CreateAsync(It.IsAny<OpenIddictApplicationDescriptor>(), It.IsAny<CancellationToken>()))
                .Callback<OpenIddictApplicationDescriptor, CancellationToken>((descriptor, _) => callback?.Invoke(descriptor))
                .ReturnsAsync(new OpenIddictApplication());

            mock.Setup(manager => manager.GetIdAsync(It.IsAny<OpenIddictApplication>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(RegisteredApplicationId);
        });

    private void ConfigureRegistrationManagement(OpenIddictServerBuilder options)
        => ConfigureRegistrationManagement(options, status: Statuses.Valid);

    private void ConfigureRegistrationManagement(OpenIddictServerBuilder options, string status = Statuses.Valid,
        Action<Mock<OpenIddictApplicationManager<OpenIddictApplication>>>? configuration = null)
    {
        var application = new OpenIddictApplication();
        var token = new OpenIddictToken();

        options.SetRegistrationEndpointUris(RegistrationEndpoint)
               .SetRegistrationManagementEndpointUris(RegistrationManagementEndpoint);

        options.Services.AddSingleton(CreateApplicationManager(mock =>
        {
            mock.Setup(manager => manager.FindByIdAsync(RegisteredApplicationId, It.IsAny<CancellationToken>()))
                .ReturnsAsync(application);

            mock.Setup(manager => manager.GetClientIdAsync(application, It.IsAny<CancellationToken>()))
                .ReturnsAsync(RegisteredClientId);

            mock.Setup(manager => manager.HasClientTypeAsync(application, ClientTypes.Confidential, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.ValidateClientSecretAsync(application, It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            mock.Setup(manager => manager.PopulateAsync(It.IsAny<OpenIddictApplicationDescriptor>(), application, It.IsAny<CancellationToken>()))
                .Callback<OpenIddictApplicationDescriptor, OpenIddictApplication, CancellationToken>((descriptor, _, _) =>
                {
                    descriptor.ApplicationType = ApplicationTypes.Web;
                    descriptor.ClientId = RegisteredClientId;
                    descriptor.ClientType = ClientTypes.Confidential;
                    descriptor.DisplayName = "Fabrikam";
                    descriptor.RedirectUris.Add(new Uri("https://www.fabrikam.com/path"));
                    descriptor.Permissions.UnionWith(
                    [
                        Permissions.Endpoints.Authorization,
                        Permissions.Endpoints.Token,
                        Permissions.GrantTypes.AuthorizationCode,
                        Permissions.ResponseTypes.Code
                    ]);
                    descriptor.Properties[Parameters.TokenEndpointAuthMethod] =
                        JsonSerializer.SerializeToElement(ClientAuthenticationMethods.ClientSecretBasic);
                })
                .Returns(ValueTask.CompletedTask);

            configuration?.Invoke(mock);
        }));

        options.Services.AddSingleton(CreateTokenManager(mock =>
        {
            mock.Setup(manager => manager.FindByReferenceIdAsync(RegistrationAccessToken, It.IsAny<CancellationToken>()))
                .ReturnsAsync(token);

            mock.Setup(manager => manager.HasTypeAsync(token, TokenTypeIdentifiers.Private.RegistrationAccessToken, It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            mock.Setup(manager => manager.HasStatusAsync(token, Statuses.Valid, It.IsAny<CancellationToken>()))
                .ReturnsAsync(status is Statuses.Valid);

            mock.Setup(manager => manager.GetApplicationIdAsync(token, It.IsAny<CancellationToken>()))
                .ReturnsAsync(RegisteredApplicationId);
        }));
    }

    private static JsonObject CreateJsonWebKeySet(bool includePrivateParameters)
    {
        using var algorithm = RSA.Create(keySizeInBits: 2048);
        var parameters = algorithm.ExportParameters(includePrivateParameters);

        var key = new JsonObject
        {
            ["kty"] = "RSA",
            ["kid"] = "registration_key",
            ["e"] = Base64Url.EncodeToString(parameters.Exponent),
            ["n"] = Base64Url.EncodeToString(parameters.Modulus)
        };

        if (includePrivateParameters)
        {
            key["d"] = Base64Url.EncodeToString(parameters.D);
        }

        return new JsonObject { ["keys"] = new JsonArray(key) };
    }
}
