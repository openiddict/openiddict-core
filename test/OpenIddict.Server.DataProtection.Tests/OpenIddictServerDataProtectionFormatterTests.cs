using System.Security.Claims;
using Xunit;

namespace OpenIddict.Server.DataProtection.Tests;

public class OpenIddictServerDataProtectionFormatterTests 
{
    [Fact]
    public void WriteToken_ReadToken_WithEmptyClaimsPrincipal()
    {
        // Arrange
        var services = new OpenIddictServerDataProtectionFormatter();
        
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer);

        var principal = new ClaimsPrincipal();

        // Act and assert
        services.WriteToken(writer, principal);

        buffer.Seek(0, SeekOrigin.Begin);
        
        using var reader = new BinaryReader(buffer);

        var deserializedClaimsPrincipal = services.ReadToken(reader);

        Assert.NotNull(deserializedClaimsPrincipal);
    }

    [Fact]
    public void WriteToken_ReadToken_PreservesMultiplePrivateClaims()
    {
        // Arrange
        var formatter = new OpenIddictServerDataProtectionFormatter();
        var principal = new ClaimsPrincipal(new ClaimsIdentity("Bearer"))
            .SetAudiences("Contoso", "Fabrikam")
            .SetPresenters("client1", "client2")
            .SetResources("resource1", "resource2")
            .SetScopes("openid", "profile");

        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer);

        // Act
        formatter.WriteToken(writer, principal);
        buffer.Position = 0;
        using var reader = new BinaryReader(buffer);
        var result = formatter.ReadToken(reader);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(["Contoso", "Fabrikam"], result.GetAudiences().OrderBy(value => value, StringComparer.Ordinal), StringComparer.Ordinal);
        Assert.Equal(["client1", "client2"], result.GetPresenters().OrderBy(value => value, StringComparer.Ordinal), StringComparer.Ordinal);
        Assert.Equal(["resource1", "resource2"], result.GetResources().OrderBy(value => value, StringComparer.Ordinal), StringComparer.Ordinal);
        Assert.Equal(["openid", "profile"], result.GetScopes().OrderBy(value => value, StringComparer.Ordinal), StringComparer.Ordinal);
    }
}
