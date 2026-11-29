/*
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * See https://github.com/openiddict/openiddict-core for more information concerning
 * the license and the contributors participating to this project.
 */

using System.ComponentModel;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Core;

namespace OpenIddict.EntityFramework;

/// <summary>
/// Contains the methods required to ensure that the OpenIddict Entity Framework 6.x configuration is valid.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Advanced)]
public sealed class OpenIddictEntityFrameworkConfiguration : IPostConfigureOptions<OpenIddictEntityFrameworkOptions>
{
    private readonly IServiceProvider _provider;

    /// <summary>
    /// Creates a new instance of the <see cref="OpenIddictEntityFrameworkConfiguration"/> class.
    /// </summary>
    /// <param name="provider">The service provider.</param>
    public OpenIddictEntityFrameworkConfiguration(IServiceProvider provider)
        => _provider = provider ?? throw new ArgumentNullException(nameof(provider));

    /// <inheritdoc/>
    public void PostConfigure(string? name, OpenIddictEntityFrameworkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.TimeProvider ??= _provider.GetRequiredService<IOptionsMonitor<OpenIddictCoreOptions>>().CurrentValue.TimeProvider
            ?? _provider.GetService<TimeProvider>()
            ?? TimeProvider.System;
    }
}
