using System;
using System.Diagnostics;
using System.Windows;
using Wpf.Ui.Controls;
using MessageBox = System.Windows.MessageBox;
using MessageBoxButton = System.Windows.MessageBoxButton;
using MessageBoxImage = System.Windows.MessageBoxImage;

namespace ACMECertManager
{
    public partial class UpdateCheckWindow : FluentWindow
    {
        private readonly string? _releasePageUrl;

        public UpdateCheckWindow(UpdateCheckResult result)
        {
            InitializeComponent();
            ArgumentNullException.ThrowIfNull(result);

            _releasePageUrl = result.ReleasePageUrl;
            ApplyResult(result);
        }

        private void ApplyResult(UpdateCheckResult result)
        {
            txtSummary.Text = result.Message;

            switch (result.Status)
            {
                case UpdateCheckStatus.UpdateAvailable:
                    txtHeadline.Text = $"Update available: {result.LatestVersion}";
                    infoStatus.Title = "A newer release is available";
                    infoStatus.Message = "This check does not download or install anything. Open the release page to get the new zip.";
                    infoStatus.Severity = InfoBarSeverity.Informational;
                    cardReleaseNotes.Visibility = Visibility.Visible;
                    txtReleaseNotes.Text = result.ReleaseNotes ?? "No release notes were provided.";
                    btnOpenReleasePage.Visibility = string.IsNullOrWhiteSpace(_releasePageUrl)
                        ? Visibility.Collapsed
                        : Visibility.Visible;
                    Height = 560;
                    break;
                case UpdateCheckStatus.UpToDate:
                    txtHeadline.Text = "You're up to date";
                    infoStatus.Title = "No newer release";
                    infoStatus.Message = $"Current version: {result.CurrentVersion}";
                    infoStatus.Severity = InfoBarSeverity.Success;
                    Height = 320;
                    break;
                case UpdateCheckStatus.RateLimited:
                    txtHeadline.Text = "Update check limited";
                    infoStatus.Title = "GitHub rate limit";
                    infoStatus.Message = result.Message;
                    infoStatus.Severity = InfoBarSeverity.Warning;
                    Height = 320;
                    break;
                case UpdateCheckStatus.NoReleases:
                    txtHeadline.Text = "No releases found";
                    infoStatus.Title = "Nothing to compare";
                    infoStatus.Message = result.Message;
                    infoStatus.Severity = InfoBarSeverity.Warning;
                    Height = 320;
                    break;
                case UpdateCheckStatus.NetworkError:
                case UpdateCheckStatus.TimedOut:
                    txtHeadline.Text = "Could not check for updates";
                    infoStatus.Title = result.Status == UpdateCheckStatus.TimedOut ? "Timed out" : "Network error";
                    infoStatus.Message = result.Message;
                    infoStatus.Severity = InfoBarSeverity.Error;
                    Height = 320;
                    break;
                default:
                    txtHeadline.Text = "Could not check for updates";
                    infoStatus.Title = "Update check failed";
                    infoStatus.Message = result.Message;
                    infoStatus.Severity = InfoBarSeverity.Warning;
                    Height = 320;
                    break;
            }
        }

        private void OpenReleasePage_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(_releasePageUrl))
            {
                return;
            }

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = _releasePageUrl,
                    UseShellExecute = true
                });
            }
            catch (Exception ex) when (ex is InvalidOperationException
                or System.ComponentModel.Win32Exception
                or System.IO.IOException
                or UnauthorizedAccessException)
            {
                MessageBox.Show(ex.Message, "Open Release Page", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void Close_Click(object sender, RoutedEventArgs e)
        {
            Close();
        }
    }
}
