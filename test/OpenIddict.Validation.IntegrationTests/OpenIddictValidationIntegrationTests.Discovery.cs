/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.Buffers.Text;
using System.Collections.Immutable;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Xunit;
using static OpenIddict.Validation.OpenIddictValidationEvents;

namespace OpenIddict.Validation.IntegrationTests;

public abstract partial class OpenIddictValidationIntegrationTests
{
    [Fact]
    public async Task ProtectedResourceMetadataEndpoint_IsDisabledByDefault()
    {
        // Arrange
        await using var server = await CreateServerAsync();
        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response["name"]);
    }

    [Theory]
    [InlineData(nameof(HttpMethod.Delete))]
    [InlineData(nameof(HttpMethod.Options))]
    [InlineData(nameof(HttpMethod.Post))]
    [InlineData(nameof(HttpMethod.Put))]
    [InlineData(nameof(HttpMethod.Trace))]
    public async Task ExtractProtectedResourceMetadataRequest_UnexpectedMethodReturnsAnError(string method)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.SendAsync(method, "/.well-known/oauth-protected-resource", new OpenIddictRequest());

        // Assert
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2084), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2084), response.ErrorUri);
    }

    [Fact]
    public async Task ExtractProtectedResourceMetadataRequest_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<ExtractProtectedResourceMetadataRequestContext>(builder =>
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
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_ResourceIsAutomaticallyInferred()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal(client.HttpClient.BaseAddress!.AbsoluteUri, (string?) response[Metadata.Resource]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_RegisteredResourceIsAlwaysPreferred()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
            options.SetResource("https://api.fabrikam.com/resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("https://api.fabrikam.com/resource", (string?) response[Metadata.Resource]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_AuthorizationServersAreReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal(["https://contoso.com/"], (ImmutableArray<string?>?) response[Metadata.AuthorizationServers]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_AuthorizationServersAreResolvedFromServerConfiguration()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.Configure(options =>
            {
                options.Issuer = null;
                options.ConfigurationManager = new StaticConfigurationManager<OpenIddictConfiguration>(new OpenIddictConfiguration
                {
                    Issuer = new Uri("https://fabrikam.com/tenant/")
                });
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal(["https://fabrikam.com/tenant/"], (ImmutableArray<string?>?) response[Metadata.AuthorizationServers]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_RejectsRequestWhenConfigurationCannotBeResolved()
    {
        // Arrange
        var manager = Mock.Of<IConfigurationManager<OpenIddictConfiguration>>(manager =>
            manager.GetConfigurationAsync(It.IsAny<CancellationToken>()) == Task.FromException<OpenIddictConfiguration>(new Exception()));

        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.Configure(options => options.ConfigurationManager = manager);

            options.Services.RemoveAll<IValidateOptions<OpenIddictValidationOptions>>();
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal(Errors.ServerError, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2170), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2170), response.ErrorUri);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_NoJsonWebKeySetUriIsReturnedWhenEndpointIsDisabled()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.False(response.HasParameter(Metadata.JwksUri));
    }

    [Theory]
    [InlineData("/.well-known/jwks", "http://localhost/.well-known/jwks")]
    [InlineData("https://fabrikam.com/jwks", "https://fabrikam.com/jwks")]
    public async Task HandleProtectedResourceMetadataRequest_JsonWebKeySetUriIsReturnedWhenEndpointIsEnabled(string uri, string expected)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
            options.SetJsonWebKeySetEndpointUris(uri);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal(expected, (string?) response[Metadata.JwksUri]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_NoSupportedScopesPropertyIsReturnedWhenNoScopeIsConfigured()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.False(response.HasParameter(Metadata.ScopesSupported));
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_ConfiguredScopesAreReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
            options.RegisterScopes("custom_scope", "files:read");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");
        var scopes = (ImmutableArray<string?>?) response[Metadata.ScopesSupported];

        // Assert
        Assert.NotNull(scopes);
        Assert.Contains("custom_scope", scopes.Value, StringComparer.Ordinal);
        Assert.Contains("files:read", scopes.Value, StringComparer.Ordinal);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_SupportedBearerMethodsAreReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");
        var methods = (ImmutableArray<string?>?) response[Metadata.BearerMethodsSupported];

        // Assert
        Assert.NotNull(methods);
        Assert.Equal(3, methods.Value.Length);
        Assert.Contains(BearerMethods.Header, methods.Value, StringComparer.Ordinal);
        Assert.Contains(BearerMethods.Body, methods.Value, StringComparer.Ordinal);
        Assert.Contains(BearerMethods.Query, methods.Value, StringComparer.Ordinal);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_TlsClientCertificateBoundAccessTokensIsReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.True((bool?) response[Metadata.TlsClientCertificateBoundAccessTokens]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_CustomMetadataIsReturned()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<HandleProtectedResourceMetadataRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.ResourceName = "Contoso API";
                    context.ResourceDocumentation = new Uri("https://contoso.com/docs");
                    context.ResourcePolicyUri = new Uri("https://contoso.com/policy");
                    context.ResourceTermsOfServiceUri = new Uri("https://contoso.com/tos");
                    context.ResourceSigningAlgorithms.Add(SecurityAlgorithms.RsaSha256);
                    context.Metadata["custom_metadata"] = "value";

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("Contoso API", (string?) response[Metadata.ResourceName]);
        Assert.Equal("https://contoso.com/docs", (string?) response[Metadata.ResourceDocumentation]);
        Assert.Equal("https://contoso.com/policy", (string?) response[Metadata.ResourcePolicyUri]);
        Assert.Equal("https://contoso.com/tos", (string?) response[Metadata.ResourceTosUri]);
        Assert.Equal([SecurityAlgorithms.RsaSha256], (ImmutableArray<string?>?) response[Metadata.ResourceSigningAlgValuesSupported]);
        Assert.Equal("value", (string?) response["custom_metadata"]);
    }

    [Theory]
    [InlineData("custom_error", null, null)]
    [InlineData("custom_error", "custom_description", null)]
    [InlineData("custom_error", "custom_description", "custom_uri")]
    [InlineData(null, "custom_description", null)]
    [InlineData(null, "custom_description", "custom_uri")]
    [InlineData(null, null, "custom_uri")]
    [InlineData(null, null, null)]
    public async Task HandleProtectedResourceMetadataRequest_AllowsRejectingRequest(string? error, string? description, string? uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<HandleProtectedResourceMetadataRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Reject(error, description, uri);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal(error ?? Errors.InvalidRequest, response.Error);
        Assert.Equal(description, response.ErrorDescription);
        Assert.Equal(uri, response.ErrorUri);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<HandleProtectedResourceMetadataRequestContext>(builder =>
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
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task HandleProtectedResourceMetadataRequest_AllowsSkippingHandler()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<HandleProtectedResourceMetadataRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response["name"]);
    }

    [Fact]
    public async Task ApplyProtectedResourceMetadataResponse_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<ApplyProtectedResourceMetadataResponseContext>(builder =>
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
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task ApplyProtectedResourceMetadataResponse_ResponseContainsCustomParameters()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<ApplyProtectedResourceMetadataResponseContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Response["custom_parameter"] = "custom_value";
                    context.Response["parameter_with_multiple_values"] = new(["custom_value_1", "custom_value_2"]);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/oauth-protected-resource");

        // Assert
        Assert.Equal("custom_value", (string?) response["custom_parameter"]);
        Assert.Equal<string?>(["custom_value_1", "custom_value_2"], ((ImmutableArray<string?>?) response["parameter_with_multiple_values"])!.Value, StringComparer.Ordinal);
    }

    [Fact]
    public async Task ProcessChallenge_NoResourceMetadataParameterIsReturnedWhenEndpointIsDisabled()
    {
        // Arrange
        await using var server = await CreateServerAsync();
        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest());

        // Assert
        Assert.Equal(Errors.InsufficientAccess, response.Error);
        Assert.False(response.HasParameter(Parameters.ResourceMetadata));
    }

    [Theory]
    [InlineData("/.well-known/oauth-protected-resource", "http://localhost/.well-known/oauth-protected-resource")]
    [InlineData("https://contoso.com/.well-known/oauth-protected-resource", "https://contoso.com/.well-known/oauth-protected-resource")]
    public async Task ProcessChallenge_ResourceMetadataParameterIsReturnedWhenEndpointIsEnabled(string uri, string expected)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris(uri);
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest());

        // Assert
        Assert.Equal(Errors.InsufficientAccess, response.Error);
        Assert.Equal(expected, (string?) response[Parameters.ResourceMetadata]);
    }

    [Fact]
    public async Task ProcessChallenge_ResourceMetadataParameterIsReturnedWhenAccessTokenIsMissing()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/authenticate", new OpenIddictRequest());

        // Assert
        Assert.Null(response.Error);
        Assert.Equal("http://localhost/.well-known/oauth-protected-resource", (string?) response[Parameters.ResourceMetadata]);
    }

    [Fact]
    public async Task ProcessChallenge_CustomResourceMetadataParameterIsNotOverridden()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetProtectedResourceMetadataEndpointUris("/.well-known/oauth-protected-resource");

            options.AddEventHandler<ProcessChallengeContext>(builder =>
            {
                builder.UseInlineHandler(context =>
                {
                    context.Response[Parameters.ResourceMetadata] = "https://fabrikam.com/.well-known/oauth-protected-resource";

                    return ValueTask.CompletedTask;
                });

                builder.SetOrder(OpenIddictValidationHandlers.AttachResourceMetadataParameter.Descriptor.Order - 1);
            });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.PostAsync("/challenge", new OpenIddictRequest());

        // Assert
        Assert.Equal("https://fabrikam.com/.well-known/oauth-protected-resource", (string?) response[Parameters.ResourceMetadata]);
    }

    [Fact]
    public async Task JsonWebKeySetEndpoint_IsDisabledByDefault()
    {
        // Arrange
        await using var server = await CreateServerAsync();
        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response["name"]);
    }

    [Theory]
    [InlineData(nameof(HttpMethod.Delete))]
    [InlineData(nameof(HttpMethod.Options))]
    [InlineData(nameof(HttpMethod.Post))]
    [InlineData(nameof(HttpMethod.Put))]
    [InlineData(nameof(HttpMethod.Trace))]
    public async Task ExtractJsonWebKeySetRequest_UnexpectedMethodReturnsAnError(string method)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.SendAsync(method, "/.well-known/jwks", new OpenIddictRequest());

        // Assert
        Assert.Equal(Errors.InvalidRequest, response.Error);
        Assert.Equal(SR.GetResourceString(SR.ID2084), response.ErrorDescription);
        Assert.Equal(SR.FormatID8000(SR.ID2084), response.ErrorUri);
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_EmptyKeySetIsReturnedWhenNoKeyIsRegistered()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var keys = (JsonElement) response[Parameters.Keys];

        // Assert
        Assert.Equal(JsonValueKind.Array, keys.ValueKind);
        Assert.Equal(0, keys.GetArrayLength());
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_SymmetricKeysAreIgnored()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEncryptionKey(new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(256 / 8)));
            options.AddSigningKey(new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(256 / 8)));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var keys = (JsonElement) response[Parameters.Keys];

        // Assert
        Assert.Equal(0, keys.GetArrayLength());
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_RsaEncryptionKeysAreCorrectlyExposed()
    {
        // Arrange
        using var algorithm = RSA.Create(keySizeInBits: 2048);
        var parameters = algorithm.ExportParameters(includePrivateParameters: true);

        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEncryptionKey(new RsaSecurityKey(parameters) { KeyId = "encryption_key" });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var key = response[Parameters.Keys]?[0];

        // Assert
        Assert.Null(key?[JsonWebKeyParameterNames.D]);
        Assert.Null(key?[JsonWebKeyParameterNames.DP]);
        Assert.Null(key?[JsonWebKeyParameterNames.DQ]);
        Assert.Null(key?[JsonWebKeyParameterNames.P]);
        Assert.Null(key?[JsonWebKeyParameterNames.Q]);
        Assert.Null(key?[JsonWebKeyParameterNames.QI]);

        Assert.Equal("encryption_key", (string?) key?[JsonWebKeyParameterNames.Kid]);
        Assert.Equal(JsonWebKeyUseNames.Enc, (string?) key?[JsonWebKeyParameterNames.Use]);
        Assert.Equal(JsonWebAlgorithmsKeyTypes.RSA, (string?) key?[JsonWebKeyParameterNames.Kty]);
        Assert.Equal(SecurityAlgorithms.RsaOAEP, (string?) key?[JsonWebKeyParameterNames.Alg]);
        Assert.Equal(parameters.Exponent, Base64Url.DecodeFromChars((string?) key?[JsonWebKeyParameterNames.E]));
        Assert.Equal(parameters.Modulus, Base64Url.DecodeFromChars((string?) key?[JsonWebKeyParameterNames.N]));
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_X509CertificateThumbprintsAndChainAreExposed()
    {
        // Arrange
        using var algorithm = RSA.Create(keySizeInBits: 2048);
        var request = new CertificateRequest("CN=Fabrikam", algorithm, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddSigningCredentials(new SigningCredentials(
                new X509SecurityKey(certificate, "signing_key"), SecurityAlgorithms.RsaSha256));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var key = response[Parameters.Keys]?[0];

        // Assert
        Assert.Equal("signing_key", (string?) key?[JsonWebKeyParameterNames.Kid]);
        Assert.Equal(Base64Url.EncodeToString(certificate.GetCertHash()),
            (string?) key?[JsonWebKeyParameterNames.X5t]);
        Assert.Equal(Base64Url.EncodeToString(certificate.GetCertHash(HashAlgorithmName.SHA256)),
            (string?) key?[JsonWebKeyParameterNames.X5tS256]);
        Assert.Equal([Convert.ToBase64String(certificate.RawData)],
            (ImmutableArray<string?>?) key?[JsonWebKeyParameterNames.X5c]);
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_RsaSigningKeysAreCorrectlyExposed()
    {
        // Arrange
        using var algorithm = RSA.Create(keySizeInBits: 2048);
        var parameters = algorithm.ExportParameters(includePrivateParameters: true);

        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddSigningKey(new RsaSecurityKey(parameters) { KeyId = "signing_key" });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var key = response[Parameters.Keys]?[0];

        // Assert
        Assert.Null(key?[JsonWebKeyParameterNames.D]);
        Assert.Null(key?[JsonWebKeyParameterNames.DP]);
        Assert.Null(key?[JsonWebKeyParameterNames.DQ]);
        Assert.Null(key?[JsonWebKeyParameterNames.P]);
        Assert.Null(key?[JsonWebKeyParameterNames.Q]);
        Assert.Null(key?[JsonWebKeyParameterNames.QI]);

        Assert.Equal("signing_key", (string?) key?[JsonWebKeyParameterNames.Kid]);
        Assert.Equal(JsonWebKeyUseNames.Sig, (string?) key?[JsonWebKeyParameterNames.Use]);
        Assert.Equal(JsonWebAlgorithmsKeyTypes.RSA, (string?) key?[JsonWebKeyParameterNames.Kty]);
        Assert.Equal(SecurityAlgorithms.RsaSha256, (string?) key?[JsonWebKeyParameterNames.Alg]);
        Assert.Equal(parameters.Exponent, Base64Url.DecodeFromChars((string?) key?[JsonWebKeyParameterNames.E]));
        Assert.Equal(parameters.Modulus, Base64Url.DecodeFromChars((string?) key?[JsonWebKeyParameterNames.N]));
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_EcdsaSigningKeysAreCorrectlyExposed()
    {
        // Arrange
        using var algorithm = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = algorithm.ExportParameters(includePrivateParameters: true);

        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddSigningKey(new ECDsaSecurityKey(algorithm) { KeyId = "signing_key" });
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var key = response[Parameters.Keys]?[0];

        // Assert
        Assert.Null(key?[JsonWebKeyParameterNames.D]);

        Assert.Equal("signing_key", (string?) key?[JsonWebKeyParameterNames.Kid]);
        Assert.Equal(JsonWebKeyUseNames.Sig, (string?) key?[JsonWebKeyParameterNames.Use]);
        Assert.Equal(JsonWebAlgorithmsKeyTypes.EllipticCurve, (string?) key?[JsonWebKeyParameterNames.Kty]);
        Assert.Equal(JsonWebKeyECTypes.P256, (string?) key?[JsonWebKeyParameterNames.Crv]);
        Assert.Equal(SecurityAlgorithms.EcdsaSha256, (string?) key?[JsonWebKeyParameterNames.Alg]);
        Assert.Equal(parameters.Q.X, Base64Url.DecodeFromChars((string?) key?[JsonWebKeyParameterNames.X]));
        Assert.Equal(parameters.Q.Y, Base64Url.DecodeFromChars((string?) key?[JsonWebKeyParameterNames.Y]));
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_EncryptionAndSigningKeysAreBothExposed()
    {
        // Arrange
        using var encryption = RSA.Create(keySizeInBits: 2048);
        using var signing = RSA.Create(keySizeInBits: 2048);

        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEncryptionKey(new RsaSecurityKey(encryption));
            options.AddSigningKey(new RsaSecurityKey(signing));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");
        var keys = (JsonElement) response[Parameters.Keys];

        // Assert
        Assert.Equal(2, keys.GetArrayLength());
        Assert.Equal(JsonWebKeyUseNames.Enc, keys[0].GetProperty(JsonWebKeyParameterNames.Use).GetString());
        Assert.Equal(JsonWebKeyUseNames.Sig, keys[1].GetProperty(JsonWebKeyParameterNames.Use).GetString());
    }

    [Theory]
    [InlineData("custom_error", null, null)]
    [InlineData("custom_error", "custom_description", null)]
    [InlineData("custom_error", "custom_description", "custom_uri")]
    [InlineData(null, "custom_description", null)]
    [InlineData(null, "custom_description", "custom_uri")]
    [InlineData(null, null, "custom_uri")]
    [InlineData(null, null, null)]
    public async Task HandleJsonWebKeySetRequest_AllowsRejectingRequest(string? error, string? description, string? uri)
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEventHandler<HandleJsonWebKeySetRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.Reject(error, description, uri);

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");

        // Assert
        Assert.Equal(error ?? Errors.InvalidRequest, response.Error);
        Assert.Equal(description, response.ErrorDescription);
        Assert.Equal(uri, response.ErrorUri);
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEventHandler<HandleJsonWebKeySetRequestContext>(builder =>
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
        var response = await client.GetAsync("/.well-known/jwks");

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }

    [Fact]
    public async Task HandleJsonWebKeySetRequest_AllowsSkippingHandler()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEventHandler<HandleJsonWebKeySetRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    context.SkipRequest();

                    return ValueTask.CompletedTask;
                }));
        });

        await using var client = await server.CreateClientAsync();

        // Act
        var response = await client.GetAsync("/.well-known/jwks");

        // Assert
        Assert.Equal("Bob le Magnifique", (string?) response["name"]);
    }

    [Fact]
    public async Task ApplyJsonWebKeySetResponse_AllowsHandlingResponse()
    {
        // Arrange
        await using var server = await CreateServerAsync(options =>
        {
            options.SetJsonWebKeySetEndpointUris("/.well-known/jwks");

            options.AddEventHandler<ApplyJsonWebKeySetResponseContext>(builder =>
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
        var response = await client.GetAsync("/.well-known/jwks");

        // Assert
        Assert.Equal("Bob le Bricoleur", (string?) response["name"]);
    }
}
