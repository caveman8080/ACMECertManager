using System;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ACMECertManager
{
    public enum UpdateCheckStatus
    {
        UpToDate,
        UpdateAvailable,
        NoReleases,
        RateLimited,
        NetworkError,
        TimedOut,
        UnreadableRelease,
        UnexpectedError
    }

    public sealed class UpdateCheckResult
    {
        public UpdateCheckStatus Status { get; init; }
        public string CurrentVersion { get; init; } = string.Empty;
        public string? LatestVersion { get; init; }
        public string? ReleaseNotes { get; init; }
        public string? ReleasePageUrl { get; init; }
        public string Message { get; init; } = string.Empty;
        public DateTimeOffset? RateLimitResetUtc { get; init; }
    }

    /// <summary>
    /// Manual GitHub release check. Callers decide when to run it; this type never
    /// downloads or installs anything.
    /// </summary>
    public sealed class UpdateChecker
    {
        public const string LatestReleaseUrl =
            "https://api.github.com/repos/caveman8080/ACMECertManager/releases/latest";

        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);

        private readonly HttpClient _httpClient;
        private readonly string _currentVersion;

        public UpdateChecker(HttpClient httpClient, string currentVersion)
        {
            _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            _currentVersion = currentVersion ?? throw new ArgumentNullException(nameof(currentVersion));
        }

        public static HttpClient CreateHttpClient()
        {
            return new HttpClient
            {
                Timeout = DefaultTimeout
            };
        }

        public async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken = default)
        {
            var currentDisplay = AppVersion.FormatDisplay(_currentVersion);

            if (!AppVersion.TryParseStable(_currentVersion, out var currentParsed))
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.UnexpectedError,
                    CurrentVersion = currentDisplay,
                    Message = "This app's version could not be read, so the update check stopped."
                };
            }

            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(ResolveTimeout());

                using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseUrl);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                request.Headers.UserAgent.ParseAdd($"ACMECertManager/{AppVersion.FormatUserAgent(_currentVersion)}");
                request.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");

                using var response = await _httpClient
                    .SendAsync(request, timeoutCts.Token)
                    .ConfigureAwait(false);

                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    return new UpdateCheckResult
                    {
                        Status = UpdateCheckStatus.NoReleases,
                        CurrentVersion = currentDisplay,
                        Message = "No published releases were found for this app."
                    };
                }

                if (IsRateLimited(response))
                {
                    var resetUtc = TryReadRateLimitReset(response);
                    return new UpdateCheckResult
                    {
                        Status = UpdateCheckStatus.RateLimited,
                        CurrentVersion = currentDisplay,
                        RateLimitResetUtc = resetUtc,
                        Message = FormatRateLimitMessage(resetUtc)
                    };
                }

                if (!response.IsSuccessStatusCode)
                {
                    return new UpdateCheckResult
                    {
                        Status = UpdateCheckStatus.UnexpectedError,
                        CurrentVersion = currentDisplay,
                        Message = $"GitHub returned {(int)response.StatusCode} while checking for updates. Try again later."
                    };
                }

                var json = await response.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
                return InterpretReleaseJson(json, currentParsed, currentDisplay);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.TimedOut,
                    CurrentVersion = currentDisplay,
                    Message = "The update check timed out. Try again in a moment."
                };
            }
            catch (HttpRequestException)
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.NetworkError,
                    CurrentVersion = currentDisplay,
                    Message = "Could not check for updates. Check your internet connection and try again."
                };
            }
            catch (JsonException)
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.UnreadableRelease,
                    CurrentVersion = currentDisplay,
                    Message = "GitHub returned a release that this app could not read."
                };
            }
        }

        internal static UpdateCheckResult InterpretReleaseJson(
            string json,
            Version currentParsed,
            string currentDisplay)
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;

            var tagName = ReadString(root, "tag_name");
            var htmlUrl = ReadString(root, "html_url");
            var body = ReadString(root, "body");
            var prerelease = ReadBoolean(root, "prerelease");
            var draft = ReadBoolean(root, "draft");

            if (draft)
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.UnreadableRelease,
                    CurrentVersion = currentDisplay,
                    Message = "The latest GitHub release is a draft, so it was not treated as an update."
                };
            }

            if (prerelease || AppVersion.LooksLikePrerelease(tagName))
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.UnreadableRelease,
                    CurrentVersion = currentDisplay,
                    LatestVersion = string.IsNullOrWhiteSpace(tagName) ? null : tagName,
                    ReleasePageUrl = SanitizeReleaseUrl(htmlUrl),
                    Message = "The latest GitHub release is a pre-release, so it was not treated as an update."
                };
            }

            if (!AppVersion.TryParseStable(tagName, out var latestParsed))
            {
                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.UnreadableRelease,
                    CurrentVersion = currentDisplay,
                    LatestVersion = string.IsNullOrWhiteSpace(tagName) ? null : tagName,
                    ReleasePageUrl = SanitizeReleaseUrl(htmlUrl),
                    Message = "The latest release version could not be read."
                };
            }

            var latestDisplay = AppVersion.FormatDisplay(tagName);
            if (AppVersion.Compare(latestParsed, currentParsed) > 0)
            {
                var notes = string.IsNullOrWhiteSpace(body)
                    ? "No release notes were provided."
                    : body.Trim();

                return new UpdateCheckResult
                {
                    Status = UpdateCheckStatus.UpdateAvailable,
                    CurrentVersion = currentDisplay,
                    LatestVersion = latestDisplay,
                    ReleaseNotes = notes,
                    ReleasePageUrl = SanitizeReleaseUrl(htmlUrl),
                    Message = $"Version {latestDisplay} is available. You are running {currentDisplay}."
                };
            }

            return new UpdateCheckResult
            {
                Status = UpdateCheckStatus.UpToDate,
                CurrentVersion = currentDisplay,
                LatestVersion = latestDisplay,
                Message = $"This app is up to date. You are running {currentDisplay}."
            };
        }

        internal static bool IsRateLimited(HttpResponseMessage response)
        {
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                return true;
            }

            if (response.StatusCode != HttpStatusCode.Forbidden)
            {
                return false;
            }

            if (response.Headers.RetryAfter is not null)
            {
                return true;
            }

            if (TryGetHeader(response, "X-RateLimit-Remaining", out var remaining))
            {
                return remaining.Trim() == "0";
            }

            return TryGetHeader(response, "X-RateLimit-Reset", out _);
        }

        internal static DateTimeOffset? TryReadRateLimitReset(HttpResponseMessage response)
        {
            if (response.Headers.RetryAfter?.Date is DateTimeOffset retryDate)
            {
                return retryDate.ToUniversalTime();
            }

            if (response.Headers.RetryAfter?.Delta is TimeSpan retryDelta)
            {
                return DateTimeOffset.UtcNow.Add(retryDelta);
            }

            if (TryGetHeader(response, "X-RateLimit-Reset", out var resetValue) &&
                long.TryParse(resetValue.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var unixSeconds) &&
                unixSeconds > 0)
            {
                try
                {
                    return DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
                }
                catch (ArgumentOutOfRangeException)
                {
                    return null;
                }
            }

            return null;
        }

        private TimeSpan ResolveTimeout()
        {
            if (_httpClient.Timeout > TimeSpan.Zero &&
                _httpClient.Timeout != Timeout.InfiniteTimeSpan)
            {
                return _httpClient.Timeout;
            }

            return DefaultTimeout;
        }

        internal static string FormatRateLimitMessage(DateTimeOffset? resetUtc)
        {
            if (resetUtc is DateTimeOffset reset)
            {
                return $"GitHub is limiting update checks right now. Try again after {reset.UtcDateTime:yyyy-MM-dd HH:mm} UTC.";
            }

            return "GitHub is limiting update checks right now. Try again later.";
        }

        internal static string? SanitizeReleaseUrl(string? htmlUrl)
        {
            if (string.IsNullOrWhiteSpace(htmlUrl))
            {
                return null;
            }

            if (!Uri.TryCreate(htmlUrl.Trim(), UriKind.Absolute, out var uri))
            {
                return null;
            }

            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            if (!string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return uri.AbsoluteUri;
        }

        private static string? ReadString(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            return value.GetString();
        }

        private static bool ReadBoolean(JsonElement root, string name)
        {
            return root.TryGetProperty(name, out var value) &&
                   value.ValueKind is JsonValueKind.True;
        }

        private static bool TryGetHeader(HttpResponseMessage response, string name, out string value)
        {
            value = string.Empty;
            if (!response.Headers.TryGetValues(name, out var values))
            {
                return false;
            }

            foreach (var headerValue in values)
            {
                if (!string.IsNullOrWhiteSpace(headerValue))
                {
                    value = headerValue;
                    return true;
                }
            }

            return false;
        }
    }

    public static class AppVersion
    {
        public static bool TryParseStable(string? input, out Version version)
        {
            version = new Version(0, 0);
            if (string.IsNullOrWhiteSpace(input))
            {
                return false;
            }

            var trimmed = input.Trim();
            if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
            {
                trimmed = trimmed[1..];
            }

            if (LooksLikePrerelease(trimmed) || trimmed.Contains('+', StringComparison.Ordinal))
            {
                return false;
            }

            if (!Version.TryParse(trimmed, out var parsed) || parsed is null)
            {
                return false;
            }

            version = Normalize(parsed);
            return true;
        }

        public static bool LooksLikePrerelease(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                return false;
            }

            var trimmed = input.Trim();
            if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
            {
                trimmed = trimmed[1..];
            }

            var separator = trimmed.IndexOf('-');
            return separator >= 0 && separator < trimmed.Length - 1;
        }

        public static int Compare(Version left, Version right)
        {
            var normalizedLeft = Normalize(left);
            var normalizedRight = Normalize(right);
            return normalizedLeft.CompareTo(normalizedRight);
        }

        public static Version Normalize(Version version)
        {
            var build = version.Build < 0 ? 0 : version.Build;
            var revision = version.Revision < 0 ? 0 : version.Revision;
            return new Version(version.Major, version.Minor, build, revision);
        }

        public static string FormatDisplay(string? input)
        {
            if (TryParseStable(input, out var version))
            {
                return $"v{version.Major}.{version.Minor}.{version.Build}";
            }

            if (string.IsNullOrWhiteSpace(input))
            {
                return "v0.0.0";
            }

            var trimmed = input.Trim();
            return trimmed.StartsWith('v') || trimmed.StartsWith('V') ? trimmed : $"v{trimmed}";
        }

        public static string FormatUserAgent(string? input)
        {
            if (TryParseStable(input, out var version))
            {
                return $"{version.Major}.{version.Minor}.{version.Build}";
            }

            if (string.IsNullOrWhiteSpace(input))
            {
                return "unknown";
            }

            var trimmed = input.Trim();
            if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
            {
                trimmed = trimmed[1..];
            }

            return string.IsNullOrWhiteSpace(trimmed) ? "unknown" : trimmed;
        }
    }
}
