using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace ACMECertManager.Tests;

public sealed class UpdateCheckerTests
{
    [Theory]
    [InlineData("v1.5.2", "1.5.2.0")]
    [InlineData("1.5.2", "v1.5.2")]
    [InlineData("1.5.2.0", "v1.5.2")]
    [InlineData("V1.5.2", "1.5.2")]
    public void TryParseStable_TreatsLeadingVAndFourPartVersionsAsEqual(string left, string right)
    {
        Assert.True(AppVersion.TryParseStable(left, out var leftVersion));
        Assert.True(AppVersion.TryParseStable(right, out var rightVersion));
        Assert.Equal(0, AppVersion.Compare(leftVersion, rightVersion));
    }

    [Fact]
    public void Compare_DetectsNewerAndOlderVersions()
    {
        Assert.True(AppVersion.TryParseStable("1.5.2.0", out var current));
        Assert.True(AppVersion.TryParseStable("v1.6.0", out var newer));
        Assert.True(AppVersion.TryParseStable("v1.5.1", out var older));

        Assert.True(AppVersion.Compare(newer, current) > 0);
        Assert.True(AppVersion.Compare(older, current) < 0);
    }

    [Theory]
    [InlineData("v1.6.0-beta.1")]
    [InlineData("1.6.0-rc1")]
    [InlineData("nightly")]
    [InlineData("")]
    [InlineData("v")]
    public void TryParseStable_RejectsPrereleaseAndUnparseableTags(string tag)
    {
        Assert.False(AppVersion.TryParseStable(tag, out _));
    }

    [Fact]
    public async Task CheckAsync_ReportsNewerRelease()
    {
        var handler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, ReleaseJson("v1.6.0", "Notes for 1.6.0")));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2.0");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.UpdateAvailable, result.Status);
        Assert.Equal("v1.5.2", result.CurrentVersion);
        Assert.Equal("v1.6.0", result.LatestVersion);
        Assert.Equal("Notes for 1.6.0", result.ReleaseNotes);
        Assert.Equal("https://github.com/caveman8080/ACMECertManager/releases/tag/v1.6.0", result.ReleasePageUrl);
        Assert.Contains("v1.6.0", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CheckAsync_ReportsSameVersionAsUpToDate()
    {
        var handler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, ReleaseJson("v1.5.2", "Same")));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2.0");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.UpToDate, result.Status);
        Assert.Equal("v1.5.2", result.CurrentVersion);
        Assert.Contains("up to date", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("v1.5.2", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CheckAsync_ReportsOlderReleaseAsUpToDate()
    {
        var handler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, ReleaseJson("v1.4.0", "Older")));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.UpToDate, result.Status);
        Assert.Contains("up to date", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_ReportsMissingReleasesOn404()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound)
        {
            Content = new StringContent("{\"message\":\"Not Found\"}", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.NoReleases, result.Status);
        Assert.Contains("No published releases", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    public async Task CheckAsync_ReportsRateLimitAndResetTime(HttpStatusCode statusCode)
    {
        var reset = DateTimeOffset.Parse("2026-12-29T18:00:00Z").ToUnixTimeSeconds();
        var handler = new StubHandler(_ =>
        {
            var response = new HttpResponseMessage(statusCode)
            {
                Content = new StringContent("{\"message\":\"API rate limit exceeded\"}", Encoding.UTF8, "application/json")
            };
            response.Headers.TryAddWithoutValidation("X-RateLimit-Remaining", "0");
            response.Headers.TryAddWithoutValidation("X-RateLimit-Reset", reset.ToString());
            return response;
        });
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.RateLimited, result.Status);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(reset), result.RateLimitResetUtc);
        Assert.Contains("limiting update checks", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("2026-12-29 18:00 UTC", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CheckAsync_TreatsSecondaryRateLimitWithRetryAfterAsRateLimited()
    {
        var handler = new StubHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Forbidden)
            {
                Content = new StringContent("{\"message\":\"You have exceeded a secondary rate limit\"}", Encoding.UTF8, "application/json")
            };
            response.Headers.TryAddWithoutValidation("X-RateLimit-Remaining", "42");
            response.Headers.TryAddWithoutValidation("X-RateLimit-Reset", DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds().ToString());
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(2));
            return response;
        });
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var before = DateTimeOffset.UtcNow;
        var result = await checker.CheckAsync();
        var after = DateTimeOffset.UtcNow;

        Assert.Equal(UpdateCheckStatus.RateLimited, result.Status);
        Assert.NotNull(result.RateLimitResetUtc);
        Assert.InRange(result.RateLimitResetUtc!.Value, before.AddMinutes(2).AddSeconds(-5), after.AddMinutes(2).AddSeconds(5));
        Assert.Contains("limiting update checks", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_ReportsNetworkFailure()
    {
        var handler = new StubHandler(_ => throw new HttpRequestException("No such host is known."));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.NetworkError, result.Status);
        Assert.Contains("internet connection", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_ReportsTimeout()
    {
        var handler = new StubHandler(_ => throw new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout."));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.TimedOut, result.Status);
        Assert.Contains("timed out", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_TimesOutWhenResponseBodyStalls()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StallContent()
        });
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(200)
        };
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.TimedOut, result.Status);
        Assert.Contains("timed out", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_SendsUserAgentAndAcceptWithoutAuthorization()
    {
        HttpRequestMessage? captured = null;
        var handler = new StubHandler(request =>
        {
            captured = request;
            return JsonResponse(HttpStatusCode.OK, ReleaseJson("v1.5.2", "Same"));
        });
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2.0");

        await checker.CheckAsync();

        Assert.NotNull(captured);
        Assert.Equal(HttpMethod.Get, captured!.Method);
        Assert.Equal(UpdateChecker.LatestReleaseUrl, captured.RequestUri?.ToString());
        Assert.Contains(captured.Headers.Accept, value => value.MediaType == "application/vnd.github+json");
        Assert.Contains(captured.Headers.UserAgent, value => value.Product?.Name == "ACMECertManager" && value.Product.Version == "1.5.2");
        Assert.Null(captured.Headers.Authorization);
        Assert.False(captured.Headers.Contains("Authorization"));
    }

    [Fact]
    public async Task CheckAsync_DoesNotTreatPrereleaseTagAsAnUpdate()
    {
        var handler = new StubHandler(_ => JsonResponse(
            HttpStatusCode.OK,
            ReleaseJson("v1.6.0-beta.1", "Beta notes", prerelease: true)));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.UnreadableRelease, result.Status);
        Assert.Contains("pre-release", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_DoesNotCrashOnUnparseableTag()
    {
        var handler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, ReleaseJson("latest", "Notes")));
        using var client = new HttpClient(handler);
        var checker = new UpdateChecker(client, "1.5.2");

        var result = await checker.CheckAsync();

        Assert.Equal(UpdateCheckStatus.UnreadableRelease, result.Status);
        Assert.Contains("could not be read", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SanitizeReleaseUrl_AllowsOnlyHttpsGitHubPages()
    {
        Assert.Equal(
            "https://github.com/caveman8080/ACMECertManager/releases/tag/v1.6.0",
            UpdateChecker.SanitizeReleaseUrl("https://github.com/caveman8080/ACMECertManager/releases/tag/v1.6.0"));
        Assert.Null(UpdateChecker.SanitizeReleaseUrl("http://github.com/caveman8080/ACMECertManager/releases/tag/v1.6.0"));
        Assert.Null(UpdateChecker.SanitizeReleaseUrl("https://example.com/release"));
        Assert.Null(UpdateChecker.SanitizeReleaseUrl("javascript:alert(1)"));
    }

    private static string ReleaseJson(string tag, string body, bool prerelease = false)
    {
        var escapedBody = body.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
        return $$"""
            {
              "tag_name": "{{tag}}",
              "html_url": "https://github.com/caveman8080/ACMECertManager/releases/tag/{{tag}}",
              "body": "{{escapedBody}}",
              "prerelease": {{(prerelease ? "true" : "false")}},
              "draft": false
            }
            """;
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode statusCode, string json)
    {
        return new HttpResponseMessage(statusCode)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(_responder(request));
        }
    }

    private sealed class StallContent : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            return SerializeToStreamAsync(stream, context, CancellationToken.None);
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            return Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task<Stream> CreateContentReadStreamAsync()
        {
            return Task.FromResult<Stream>(new StallStream());
        }
    }

    private sealed class StallStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
