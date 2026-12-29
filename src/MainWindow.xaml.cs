using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;
using Microsoft.Extensions.Logging;
using Button = System.Windows.Controls.Button;
using TextBox = System.Windows.Controls.TextBox;
using TextBlock = System.Windows.Controls.TextBlock;
using ComboBox = System.Windows.Controls.ComboBox;
using ComboBoxItem = System.Windows.Controls.ComboBoxItem;
using MessageBox = System.Windows.MessageBox;
using MessageBoxButton = System.Windows.MessageBoxButton;
using MessageBoxImage = System.Windows.MessageBoxImage;
using MessageBoxResult = System.Windows.MessageBoxResult;
using Application = System.Windows.Application;

namespace ACMECertManager
{
    public partial class MainWindow : Wpf.Ui.Controls.FluentWindow
    {
        private readonly ILogger<MainWindow> _logger;
        private readonly AcmeService _acmeService = new();
        private List<CertificateModel> _certificates = new();
        private readonly Dictionary<string, System.Windows.Controls.TextBox> _dnsFieldInputs = new(StringComparer.OrdinalIgnoreCase);
        private LogManager? _logManager;
        private List<LoadedDnsPlugin> _availablePlugins = new();
        private readonly Dictionary<string, IReadOnlyList<DnsCredentialField>> _pluginFields = new(StringComparer.OrdinalIgnoreCase);
        private bool _isSyncingNavSelection;
        private string _currentPageKey = "Manage";
        private bool _isCheckingForUpdates;

        public MainWindow()
        {
            SystemThemeWatcher.Watch(this);

            InitializeComponent();
            _logger = LoggerFactory.Create(builder => builder.AddConsole()).CreateLogger<MainWindow>();

            Loaded += (_, _) => InitializeNavigation();

            var app = (App)Application.Current;
            _logManager = new LogManager(RuntimePaths.LogsDirectory, app.MaxLogFileSizeMb);

            UpdateAdminRelaunchVisibility();
            SetMaxLogFileSizeInput(app.MaxLogFileSizeMb);
            SetAppearanceThemeSelection(app.ThemePreference);
            SetApplicationVersionText();

            _certificates = CertificateStorage.Load();
            LoadCertificatesGrid();
            LoadDnsPlugins();
            UpdateValidationUiState();

            LoadPersistedLogs();

            Log("🚀 ACME Certificate Manager started! Default = production mode");
        }

        private void SetApplicationVersionText()
        {
            if (txtAppVersion is null)
            {
                return;
            }

            txtAppVersion.Text = $"Version {GetApplicationVersionDisplay()}";
        }

        private static string GetApplicationVersionDisplay()
        {
            var assembly = Assembly.GetExecutingAssembly();
            var informationalVersion = assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
                .InformationalVersion;

            if (!string.IsNullOrWhiteSpace(informationalVersion))
            {
                var version = informationalVersion.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[0];
                if (!string.IsNullOrWhiteSpace(version))
                {
                    return version.StartsWith('v') ? version : $"v{version}";
                }
            }

            var assemblyVersion = assembly.GetName().Version;
            if (assemblyVersion is not null)
            {
                return $"v{assemblyVersion.Major}.{assemblyVersion.Minor}.{assemblyVersion.Build}";
            }

            return "v1.4.0";
        }

        private void InitializeNavigation()
        {
            if ((NavPrimaryMenu?.MenuItems?.Count ?? 0) == 0 && (NavPrimaryMenu?.FooterMenuItems?.Count ?? 0) == 0)
            {
                return;
            }

            NavigateToPage("Manage");
        }

        private void Log(string message)
        {
            txtLogs.Text += $"[{DateTime.Now:HH:mm:ss}] {message}\n";
            txtLogs.ScrollToEnd();
            _logger.LogInformation(message);

            try
            {
                _logManager?.WriteLog(message);
            }
            catch (ObjectDisposedException ex)
            {
                Debug.WriteLine($"LogManager disposed while writing log entry: {ex.Message}");
            }

            UpdateLogStatistics();
        }

        private async void IssueCertificate_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                Log("Starting certificate issuance...");
                var domains = txtDomains.Text.Split(',').Select(d => d.Trim()).Where(d => !string.IsNullOrEmpty(d)).ToArray();
                if (domains.Length == 0)
                {
                    throw new InvalidOperationException("Enter at least one domain.");
                }

                var email = txtEmail.Text?.Trim() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(email))
                {
                    throw new InvalidOperationException("Email is required. Enter a contact email for the ACME account before issuing a certificate.");
                }

                if (!email.Contains('@', StringComparison.Ordinal) || email.StartsWith('@') || email.EndsWith('@'))
                {
                    throw new InvalidOperationException("Enter a valid email address (for example, you@example.com).");
                }

                var acmeUrl = ResolveAcmeDirectoryUrl();
                var validationMethod = rbDns.IsChecked == true
                    ? ChallengeValidationMethod.Dns01
                    : rbTls.IsChecked == true
                        ? ChallengeValidationMethod.TlsAlpn01
                        : ChallengeValidationMethod.Http01;

                var hasWildcardDomain = domains.Any(d => d.StartsWith("*.", StringComparison.Ordinal));
                if (hasWildcardDomain && validationMethod != ChallengeValidationMethod.Dns01)
                {
                    throw new InvalidOperationException("Wildcard domains can only be used with DNS validation. Please choose DNS validation for names such as *.example.com.");
                }

                var httpDeployment = BuildHttpDeploymentOptions(validationMethod);
                var createPfxFile = chkCreatePfxFile.IsChecked == true;
                var keyAlgorithm = ResolveSelectedKeyAlgorithm();

                var usingStaging = AcmeService.IsStagingDirectoryUrl(acmeUrl);
                Log($"Using {(usingStaging ? "STAGING (safe)" : "PRODUCTION")} server");
                Log($"Private key algorithm: {keyAlgorithm}");
                if (!string.Equals(acmeUrl, AcmeService.LetsEncryptProductionDirectoryUrl, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(acmeUrl, AcmeService.LetsEncryptStagingDirectoryUrl, StringComparison.OrdinalIgnoreCase))
                {
                    Log($"Using custom ACME directory URL: {acmeUrl}");
                }

                DnsPluginExecution? dnsExecution = null;
                if (validationMethod == ChallengeValidationMethod.Dns01)
                {
                    if (cmbDnsPlugin.SelectedItem is not LoadedDnsPlugin loadedPlugin)
                    {
                        throw new InvalidOperationException("Select a DNS plugin before issuing a DNS-01 certificate.");
                    }

                    var credentials = CollectDnsCredentials(loadedPlugin);
                    var warning = System.Windows.MessageBox.Show(
                        "DNS plugin secrets are currently stored as plaintext in storage/dns-secrets.json. Continue?",
                        "Security Warning",
                        System.Windows.MessageBoxButton.YesNo,
                        System.Windows.MessageBoxImage.Warning);

                    if (warning != System.Windows.MessageBoxResult.Yes)
                    {
                        Log("DNS issuance canceled by user after plaintext warning.");
                        return;
                    }

                    DnsSecretStorage.SaveForPlugin(loadedPlugin.Metadata.Id, credentials, GetDnsSecretDomainContext(domains));
                    dnsExecution = new DnsPluginExecution
                    {
                        Plugin = loadedPlugin,
                        Credentials = credentials
                    };
                }

                var cert = await _acmeService.IssueCertificateAsync(
                    domains,
                    email,
                    acmeUrl,
                    validationMethod,
                    httpDeployment,
                    dnsExecution,
                    createPfxFile,
                    keyAlgorithm,
                    Log);

                RecordIssuedCertificate(cert);

                Log($"✅ SUCCESS! Certificate for {cert.Domain} issued. Expires {cert.Expires:yyyy-MM-dd}");
                ShowIssuedCertificateResult(cert, createPfxFile);
            }
            catch (InvalidOperationException ex)
            {
                Log($"❌ Error: {ex.Message}");
                System.Windows.MessageBox.Show(ex.Message, "Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            catch (ArgumentException ex)
            {
                Log($"❌ Error: {ex.Message}");
                System.Windows.MessageBox.Show(ex.Message, "Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            catch (Certes.AcmeException ex)
            {
                var message = AcmeService.FormatAcmeException(ex);
                Log($"❌ ACME Error: {message}");
                if (ex.StackTrace is not null)
                {
                    Log(ex.StackTrace);
                }

                System.Windows.MessageBox.Show(message, "ACME Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            catch (IOException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (UnauthorizedAccessException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (System.Security.SecurityException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (System.Security.Cryptography.CryptographicException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (HttpRequestException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (TaskCanceledException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (Exception ex) when (ex is not (
                OutOfMemoryException
                or StackOverflowException
                or AccessViolationException))
            {
                // Last resort: an unexpected issuance failure must be logged and shown instead of closing the window.
                Log($"❌ Error: {ex.Message}");
                if (!string.IsNullOrWhiteSpace(ex.StackTrace))
                {
                    Log(ex.StackTrace);
                }

                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void LoadCertificatesGrid()
        {
            dgCertificates.ItemsSource = null;
            dgCertificates.ItemsSource = _certificates;
            dgCertificates.Items.Refresh();
        }

        private void RelaunchAsAdmin_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (IsRunningAsAdministrator())
                {
                    UpdateAdminRelaunchVisibility();
                    Log("Already running as Administrator.");
                    MessageBox.Show("This app is already running as Administrator.", "Info", MessageBoxButton.OK, MessageBoxImage.Information);
                    return;
                }

                var currentExe = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(currentExe))
                {
                    throw new InvalidOperationException("Unable to locate current executable path.");
                }

                var startInfo = new ProcessStartInfo
                {
                    FileName = currentExe,
                    UseShellExecute = true,
                    Verb = "runas"
                };

                Process.Start(startInfo);
                Log("Launched elevated instance. Closing current window...");
                Close();
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                Log("Administrator relaunch canceled by user.");
            }
            catch (InvalidOperationException ex)
            {
                Log($"Failed to re-launch as Administrator: {ex.Message}");
                MessageBox.Show(ex.Message, "Elevation Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (Win32Exception ex)
            {
                Log($"Failed to re-launch as Administrator: {ex.Message}");
                MessageBox.Show(ex.Message, "Elevation Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            finally
            {
                UpdateAdminRelaunchVisibility();
            }
        }

        private void UpdateAdminRelaunchVisibility()
        {
            if (txtRelaunchAsAdmin is null)
            {
                return;
            }

            txtRelaunchAsAdmin.Visibility = IsRunningAsAdministrator() || !RequiresElevationForSelectedValidation()
                ? Visibility.Collapsed
                : Visibility.Visible;
        }

        private static bool IsRunningAsAdministrator()
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        private bool RequiresElevationForSelectedValidation()
        {
            return (rbHttp?.IsChecked == true && IsSelectedHttpDeploymentMethod(HttpChallengeDeploymentMethod.SelfHosted))
                || rbTls?.IsChecked == true;
        }

        private void NavPrimaryMenu_ItemInvoked(object sender, RoutedEventArgs e)
        {
            if (_isSyncingNavSelection)
            {
                return;
            }

            if (sender is not Wpf.Ui.Controls.NavigationView nav)
            {
                return;
            }

            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (_isSyncingNavSelection)
                {
                    return;
                }

                if (nav.SelectedItem is FrameworkElement selectedElement && selectedElement.Tag is string pageKey)
                {
                    NavigateToPage(pageKey);
                }
            }), System.Windows.Threading.DispatcherPriority.Background);
        }

        private void NavMenuItem_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Wpf.Ui.Controls.NavigationViewItem item && item.Tag is string pageKey)
            {
                NavigateToPage(pageKey);
            }
        }

        private void NavigateToPage(string pageKey)
        {
            if (string.IsNullOrWhiteSpace(pageKey))
            {
                return;
            }

            ShowPage(pageKey);
            _currentPageKey = pageKey;
            SelectMenuForPage(pageKey);
        }

        private void SelectMenuForPage(string pageKey)
        {
            _isSyncingNavSelection = true;
            try
            {
                NavPrimaryMenu?.Navigate(pageKey);
            }
            catch (InvalidOperationException ex)
            {
                _logger?.LogWarning(ex, "Failed to synchronize navigation menu selection for page key '{PageKey}'.", pageKey);
            }
            catch (ArgumentException ex)
            {
                _logger?.LogWarning(ex, "Failed to synchronize navigation menu selection for page key '{PageKey}'.", pageKey);
            }
            finally
            {
                _isSyncingNavSelection = false;
            }
        }

        private void ShowPage(string pageKey)
        {
            if (ManagePage is null || IssuePage is null || SettingsPage is null || LogsPage is null)
            {
                return;
            }

            ManagePage.Visibility = Visibility.Collapsed;
            IssuePage.Visibility = Visibility.Collapsed;
            SettingsPage.Visibility = Visibility.Collapsed;
            LogsPage.Visibility = Visibility.Collapsed;
            FrameworkElement pageToShow;

            switch (pageKey)
            {
                case "Issue":
                    IssuePage.Visibility = Visibility.Visible;
                    pageToShow = IssuePage;
                    SetSectionHeader(
                        "Issue New Certificate",
                        "Create a new certificate with HTTP-01, TLS-ALPN-01, or DNS-01 validation.");
                    break;
                case "Settings":
                    SettingsPage.Visibility = Visibility.Visible;
                    pageToShow = SettingsPage;
                    SetSectionHeader(
                        "Settings",
                        "Manage appearance, stored secrets, logging, and updates.");
                    break;
                case "Logs":
                    LogsPage.Visibility = Visibility.Visible;
                    pageToShow = LogsPage;
                    SetSectionHeader(
                        "Logs",
                        "Inspect activity history, export logs, or clear log files.");
                    break;
                default:
                    ManagePage.Visibility = Visibility.Visible;
                    pageToShow = ManagePage;
                    SetSectionHeader(
                        "Manage Certificates",
                        "Review, renew, revoke, or delete existing local certificates.");
                    break;
            }

            AnimatePage(pageToShow);
        }

        private void SetSectionHeader(string title, string subtitle)
        {
            if (FindName("txtSectionTitle") is TextBlock titleBlock)
            {
                titleBlock.Text = title;
            }

            if (FindName("txtSectionSubtitle") is TextBlock subtitleBlock)
            {
                subtitleBlock.Text = subtitle;
            }
        }

        private static void AnimatePage(UIElement page)
        {
            page.Opacity = 0;

            var fadeIn = new DoubleAnimation
            {
                From = 0,
                To = 1,
                Duration = TimeSpan.FromMilliseconds(170)
            };

            page.BeginAnimation(OpacityProperty, fadeIn);
        }

        private async void Renew_Click(object sender, RoutedEventArgs e)
        {
            if (dgCertificates.SelectedItem is not CertificateModel selected)
            {
                return;
            }

            if (!CertificateRenewalReplay.TryCreate(selected, out var request, out var missing) || request is null)
            {
                Log($"🔄 Renewing {selected.Domain} failed. Missing: {string.Join(", ", missing)}.");
                return;
            }

            try
            {
                DnsPluginExecution? dnsExecution = null;
                if (request.ValidationMethod == ChallengeValidationMethod.Dns01)
                {
                    var plugin = _availablePlugins.FirstOrDefault(p =>
                        string.Equals(p.Metadata.Id, request.DnsPluginId, StringComparison.Ordinal));
                    if (plugin is null)
                    {
                        Log($"🔄 Renewing {selected.Domain} failed. DNS plugin '{request.DnsPluginId}' is not loaded.");
                        return;
                    }

                    var domainContext = GetDnsSecretDomainContext(request.Domains);
                    var credentials = DnsSecretStorage.TryGetForPluginDomain(request.DnsPluginId, domainContext);
                    if (credentials is null)
                    {
                        Log($"🔄 Renewing {selected.Domain} failed. No DNS credentials are saved for this domain.");
                        return;
                    }

                    dnsExecution = new DnsPluginExecution
                    {
                        Plugin = plugin,
                        Credentials = credentials
                    };
                }

                Log($"🔄 Renewing {selected.Domain}...");
                var cert = await _acmeService.IssueCertificateAsync(
                    request.Domains,
                    request.Email,
                    request.AcmeDirectoryUrl,
                    request.ValidationMethod,
                    request.HttpDeployment,
                    dnsExecution,
                    request.CreatePfxFile,
                    request.KeyAlgorithm,
                    Log);

                RecordIssuedCertificate(cert);

                Log($"✅ SUCCESS! Certificate for {cert.Domain} renewed. Expires {cert.Expires:yyyy-MM-dd}");
                ShowIssuedCertificateResult(cert, request.CreatePfxFile);
            }
            catch (InvalidOperationException ex)
            {
                Log($"❌ Error: {ex.Message}");
                System.Windows.MessageBox.Show(ex.Message, "Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            catch (ArgumentException ex)
            {
                Log($"❌ Error: {ex.Message}");
                System.Windows.MessageBox.Show(ex.Message, "Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            catch (Certes.AcmeException ex)
            {
                var message = AcmeService.FormatAcmeException(ex);
                Log($"❌ ACME Error: {message}");
                if (ex.StackTrace is not null)
                {
                    Log(ex.StackTrace);
                }

                System.Windows.MessageBox.Show(message, "ACME Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            catch (IOException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (UnauthorizedAccessException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (System.Security.SecurityException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (System.Security.Cryptography.CryptographicException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (HttpRequestException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (TaskCanceledException ex)
            {
                Log($"❌ Error: {ex.Message}");
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (Exception ex) when (ex is not (
                OutOfMemoryException
                or StackOverflowException
                or AccessViolationException))
            {
                // Last resort: an unexpected renewal failure must be logged and shown instead of closing the window.
                Log($"❌ Error: {ex.Message}");
                if (!string.IsNullOrWhiteSpace(ex.StackTrace))
                {
                    Log(ex.StackTrace);
                }

                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void RecordIssuedCertificate(CertificateModel cert)
        {
            var existingIndex = _certificates.FindIndex(existing =>
                string.Equals(existing.OutputDirectory, cert.OutputDirectory, StringComparison.OrdinalIgnoreCase));
            if (existingIndex >= 0)
            {
                _certificates[existingIndex] = cert;
            }
            else
            {
                _certificates.Add(cert);
            }

            CertificateStorage.Save(_certificates);
            _certificates = CertificateStorage.Load();
            LoadCertificatesGrid();
        }

        private void ShowIssuedCertificateResult(CertificateModel cert, bool pfxRequested)
        {
            var pfxSkipped = pfxRequested && (string.IsNullOrWhiteSpace(cert.PfxPath) || !File.Exists(cert.PfxPath));
            if (pfxSkipped)
            {
                Log($"⚠️ PFX creation was skipped. PEM files were saved in {cert.OutputDirectory}.");
                MessageBox.Show(
                    $"PEM files were saved in:\n{cert.OutputDirectory}\n\nPFX creation was skipped. The certificate was still saved.",
                    "Certificate saved",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            var outputSummary = pfxRequested && !string.IsNullOrWhiteSpace(cert.PfxPath)
                ? $"PEM + PFX files saved in:\n{cert.OutputDirectory}"
                : $"PEM files saved in:\n{cert.OutputDirectory}";
            MessageBox.Show(
                outputSummary,
                "Success!",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }

        private void Revoke_Click(object sender, RoutedEventArgs e)
        {
            if (dgCertificates.SelectedItem is CertificateModel cert)
                _ = RevokeSelectedCertificateAsync(cert);
        }

        private void Delete_Click(object sender, RoutedEventArgs e)
        {
            if (dgCertificates.SelectedItem is not CertificateModel cert)
            {
                return;
            }

            var confirmed = MessageBox.Show(
                $"Delete local certificate files and metadata for {cert.Domain}?",
                "Delete Certificate",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirmed != MessageBoxResult.Yes)
            {
                return;
            }

            try
            {
                DeleteCertificateFiles(cert);

                _certificates.Remove(cert);
                CertificateStorage.Save(_certificates);
                LoadCertificatesGrid();
                Log($"🗑 Deleted local certificate for {cert.Domain}");
            }
            catch (IOException ex)
            {
                Log($"❌ Delete failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Delete Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (UnauthorizedAccessException ex)
            {
                Log($"❌ Delete failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Delete Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (System.Security.SecurityException ex)
            {
                Log($"❌ Delete failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Delete Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OpenFolder_Click(object sender, RoutedEventArgs e)
        {
            if (dgCertificates.SelectedItem is not CertificateModel cert)
            {
                MessageBox.Show(
                    "Select a certificate first.",
                    "Open Folder",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                return;
            }

            try
            {
                var folderPath = ResolveCertificateFolderPath(cert);
                if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
                {
                    var message = "Certificate folder was not found on disk.";
                    Log($"❌ Open folder failed for {cert.Domain}: {message}");
                    MessageBox.Show(message, "Open Folder", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                Process.Start(new ProcessStartInfo
                {
                    FileName = folderPath,
                    UseShellExecute = true
                });
                Log($"📂 Opened certificate folder for {cert.Domain}: {folderPath}");
            }
            catch (Win32Exception ex)
            {
                Log($"❌ Open folder failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Open Folder", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (IOException ex)
            {
                Log($"❌ Open folder failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Open Folder", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (UnauthorizedAccessException ex)
            {
                Log($"❌ Open folder failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Open Folder", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static string? ResolveCertificateFolderPath(CertificateModel cert)
        {
            if (!string.IsNullOrWhiteSpace(cert.OutputDirectory) && Directory.Exists(cert.OutputDirectory))
            {
                return cert.OutputDirectory;
            }

            foreach (var filePath in new[]
                     {
                         cert.CertificatePemPath,
                         cert.PrivateKeyPemPath,
                         cert.FullChainPemPath,
                         cert.ChainPemPath,
                         cert.PfxPath
                     })
            {
                if (string.IsNullOrWhiteSpace(filePath))
                {
                    continue;
                }

                var directory = Path.GetDirectoryName(filePath);
                if (!string.IsNullOrWhiteSpace(directory) && Directory.Exists(directory))
                {
                    return directory;
                }
            }

            return null;
        }

        private static void DeleteCertificateFiles(CertificateModel cert)
        {
            if (!string.IsNullOrWhiteSpace(cert.OutputDirectory) && Directory.Exists(cert.OutputDirectory))
            {
                Directory.Delete(cert.OutputDirectory, recursive: true);
                return;
            }

            TryDeleteFile(cert.PfxPath);
            TryDeleteFile(cert.CertificatePemPath);
            TryDeleteFile(cert.ChainPemPath);
            TryDeleteFile(cert.FullChainPemPath);
            TryDeleteFile(cert.PrivateKeyPemPath);
        }

        private static void TryDeleteFile(string path)
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
            {
                File.Delete(path);
            }
        }

        private void ValidationMethod_Checked(object sender, RoutedEventArgs e)
        {
            UpdateValidationUiState();
        }

        private void UpdateValidationUiState()
        {
            if (rbDns is null || rbHttp is null || rbTls is null || grpDnsPlugin is null || grpHttpDeployment is null || txtRelaunchAsAdmin is null)
            {
                return;
            }

            var dnsSelected = rbDns.IsChecked == true;
            var httpSelected = rbHttp.IsChecked == true;
            grpDnsPlugin.Visibility = dnsSelected ? Visibility.Visible : Visibility.Collapsed;
            grpHttpDeployment.Visibility = httpSelected ? Visibility.Visible : Visibility.Collapsed;
            txtRelaunchAsAdmin.Visibility = !IsRunningAsAdministrator() && RequiresElevationForSelectedValidation()
                ? Visibility.Visible
                : Visibility.Collapsed;

            UpdateHttpDeploymentUiState();
        }

        private void HttpDeploymentMethod_Changed(object sender, SelectionChangedEventArgs e)
        {
            UpdateHttpDeploymentUiState();
        }

        private void UpdateHttpDeploymentUiState()
        {
            if (pnlHttpTarget is null || pnlHttpCredentials is null || pnlHttpPublicProbe is null || pnlHttpRest is null)
            {
                return;
            }

            var method = GetSelectedHttpDeploymentMethod();

            var usesTarget = method != HttpChallengeDeploymentMethod.SelfHosted;
            var usesCredentials = method == HttpChallengeDeploymentMethod.Ftp ||
                                  method == HttpChallengeDeploymentMethod.Sftp ||
                                  method == HttpChallengeDeploymentMethod.WebDav ||
                                  method == HttpChallengeDeploymentMethod.Rest;
            var usesRestOptions = method == HttpChallengeDeploymentMethod.Rest;
            var usesProbe = method != HttpChallengeDeploymentMethod.SelfHosted;

            pnlHttpTarget.Visibility = usesTarget ? Visibility.Visible : Visibility.Collapsed;
            pnlHttpCredentials.Visibility = usesCredentials ? Visibility.Visible : Visibility.Collapsed;
            pnlHttpRest.Visibility = usesRestOptions ? Visibility.Visible : Visibility.Collapsed;
            pnlHttpPublicProbe.Visibility = usesProbe ? Visibility.Visible : Visibility.Collapsed;

            if (txtHttpTarget is not null)
            {
                txtHttpTarget.PlaceholderText = HttpDeploymentSupport.TargetPlaceholder(method);
            }

            if (txtHttpPort is not null)
            {
                txtHttpPort.PlaceholderText = HttpDeploymentSupport.PortPlaceholder(method);
            }

            if (txtHttpTargetHint is not null)
            {
                txtHttpTargetHint.Text = method == HttpChallengeDeploymentMethod.Rest
                    ? "Receives JSON with action, domain, token, keyAuthorization, and relativePath."
                    : "If this path does not already end with .well-known/acme-challenge, that folder is added automatically.";
                txtHttpTargetHint.Visibility = usesTarget ? Visibility.Visible : Visibility.Collapsed;
            }

            txtRelaunchAsAdmin.Visibility = !IsRunningAsAdministrator() && RequiresElevationForSelectedValidation()
            ? Visibility.Visible
            : Visibility.Collapsed;
        }

        private HttpChallengeDeploymentOptions? BuildHttpDeploymentOptions(ChallengeValidationMethod validationMethod)
        {
            if (validationMethod != ChallengeValidationMethod.Http01)
            {
                return null;
            }

            var method = GetSelectedHttpDeploymentMethod();
            var target = txtHttpTarget?.Text?.Trim() ?? string.Empty;
            var username = txtHttpUsername?.Text?.Trim() ?? string.Empty;
            var password = txtHttpPassword?.Password ?? string.Empty;
            var bearerToken = txtHttpBearerToken?.Password ?? string.Empty;
            var publicProbeTemplate = txtHttpPublicProbeTemplate?.Text?.Trim() ?? string.Empty;

            if (method != HttpChallengeDeploymentMethod.SelfHosted && string.IsNullOrWhiteSpace(target))
            {
                throw new InvalidOperationException("HTTP-01 target is required for the selected deployment method.");
            }

            return AcmeService.CreateHttpDeploymentOptions(
                method,
                target,
                username,
                password,
                publicProbeTemplate,
                txtHttpRestMethod?.Text,
                txtHttpHeaderName?.Text,
                txtHttpHeaderValue?.Text,
                bearerToken,
                chkHttpSkipTlsValidation?.IsChecked == true,
                ReadExplicitHttpPort(method),
                chkHttpDisablePublicProbe?.IsChecked == true);
        }

        private int? ReadExplicitHttpPort(HttpChallengeDeploymentMethod method)
        {
            if (!HttpDeploymentSupport.UsesExplicitPort(method))
            {
                return null;
            }

            var raw = txtHttpPort?.Text?.Trim() ?? string.Empty;
            if (raw.Length == 0)
            {
                return null;
            }

            if (!int.TryParse(raw, out var port) || port is < 1 or > 65535)
            {
                throw new InvalidOperationException("Port must be a whole number from 1 to 65535, or left blank to use the default for this method.");
            }

            return port;
        }

        private HttpChallengeDeploymentMethod GetSelectedHttpDeploymentMethod()
        {
            if (cmbHttpDeploymentMethod?.SelectedItem is ComboBoxItem item && item.Tag is string raw)
            {
                return AcmeService.ParseHttpDeploymentMethod(raw);
            }

            return HttpChallengeDeploymentMethod.SelfHosted;
        }

        private CertificateKeyAlgorithm ResolveSelectedKeyAlgorithm()
        {
            if (cmbKeyAlgorithm?.SelectedItem is ComboBoxItem item && item.Tag is string raw)
            {
                return AcmeService.ParseKeyAlgorithm(raw);
            }

            return CertificateKeyAlgorithm.RS256;
        }

        private bool IsSelectedHttpDeploymentMethod(HttpChallengeDeploymentMethod expected)
        {
            return GetSelectedHttpDeploymentMethod() == expected;
        }

        private string ResolveAcmeDirectoryUrl()
        {
            var customUrl = txtCustomAcmeDirectoryUrl?.Text?.Trim() ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(customUrl))
            {
                if (!Uri.TryCreate(customUrl, UriKind.Absolute, out var customUri) ||
                    (customUri.Scheme != Uri.UriSchemeHttps && customUri.Scheme != Uri.UriSchemeHttp))
                {
                    throw new InvalidOperationException("Custom ACME directory URL must be a valid absolute HTTP/HTTPS URL.");
                }

                return customUri.ToString();
            }

            var useStaging = chkUseStaging?.IsChecked == true;
            return useStaging
                ? AcmeService.LetsEncryptStagingDirectoryUrl
                : AcmeService.LetsEncryptProductionDirectoryUrl;
        }

        private static string GetDnsSecretDomainContext(IReadOnlyList<string> domains)
        {
            if (domains.Count == 0)
            {
                return string.Empty;
            }

            var firstDomain = domains[0].Trim();
            if (string.IsNullOrWhiteSpace(firstDomain))
            {
                return string.Empty;
            }

            return firstDomain.StartsWith("*.", StringComparison.Ordinal)
                ? firstDomain[2..]
                : firstDomain;
        }

        private void LoadDnsPlugins()
        {
            var discovery = DnsPluginLoader.DiscoverPlugins(RuntimePaths.PluginsDirectory);
            _availablePlugins = discovery.Plugins
                .OrderBy(p => p.Metadata.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            _pluginFields.Clear();
            foreach (var plugin in _availablePlugins)
            {
                _pluginFields[plugin.Metadata.Id] = plugin.Instance.GetCredentialFields();
            }

            cmbDnsPlugin.ItemsSource = _availablePlugins;

            if (cmbDnsPlugin.Items.Count > 0)
            {
                cmbDnsPlugin.SelectedIndex = 0;
            }

            foreach (var warning in discovery.Warnings)
            {
                Log($"⚠️ {warning}");
            }

            if (discovery.Plugins.Count == 0)
            {
                Log("No DNS plugins found in plugins folder.");
            }
            else
            {
                Log($"Loaded {discovery.Plugins.Count} DNS plugin(s).");
            }
        }

        private void DnsPluginSelection_Changed(object sender, SelectionChangedEventArgs e)
        {
            BuildDnsCredentialInputs();
        }

        private void BuildDnsCredentialInputs()
        {
            pnlDnsFields.Children.Clear();
            _dnsFieldInputs.Clear();

            if (cmbDnsPlugin.SelectedItem is not LoadedDnsPlugin selected)
            {
                txtPluginDescription.Text = "No plugin selected.";
                return;
            }

            txtPluginDescription.Text = selected.Metadata.Description;

            var allCredentials = DnsSecretStorage.GetCredentialsForPlugin(selected.Metadata.Id);

            if (allCredentials.Count > 0)
            {
                var selectLabel = new System.Windows.Controls.TextBlock
                {
                    Text = "Stored Credentials",
                    Margin = new Thickness(0, 4, 0, 2),
                    FontSize = 13,
                    FontWeight = FontWeights.SemiBold
                };
                pnlDnsFields.Children.Add(selectLabel);

                var credentialCombo = new ComboBox
                {
                    Height = 34,
                    Margin = new Thickness(0, 0, 0, 12)
                };

                credentialCombo.Items.Add(new ComboBoxItem { Content = "(use new/custom credentials)" });

                foreach (var cred in allCredentials)
                {
                    var displayName = string.IsNullOrEmpty(cred.Domain) ? "(default)" : cred.Domain;
                    credentialCombo.Items.Add(new ComboBoxItem { Content = displayName, Tag = cred });
                }

                credentialCombo.SelectedIndex = 0;
                credentialCombo.SelectionChanged += (s, e) =>
                {
                    if (credentialCombo.SelectedItem is ComboBoxItem item && item.Tag is DnsSecretCredential selectedCred)
                    {
                        PopulateDnsFieldsFromCredential(selected, selectedCred.Values);
                    }
                    else
                    {
                        ClearDnsFields(selected);
                    }
                };

                pnlDnsFields.Children.Add(credentialCombo);
            }

            // The "(use new/custom credentials)" entry is selected by default, so start with empty
            // inputs. Stored values are only filled in when the user picks a stored credential.
            var pluginFields = selected.Instance.GetCredentialFields();
            var initialValues = DnsCredentialFormValues.Resolve(pluginFields, null);

            foreach (var field in pluginFields)
            {
                var label = new System.Windows.Controls.TextBlock
                {
                    Text = field.IsRequired ? $"{field.Label} *" : field.Label,
                    Margin = new Thickness(0, 4, 0, 2),
                    FontSize = 13,
                    FontWeight = FontWeights.SemiBold
                };
                pnlDnsFields.Children.Add(label);

                var input = new TextBox
                {
                    Height = 34,
                    Padding = new Thickness(8, 4, 8, 4),
                    ToolTip = field.Placeholder
                };

                input.Text = initialValues[field.Name];

                _dnsFieldInputs[field.Name] = input;
                pnlDnsFields.Children.Add(input);

                if (!string.IsNullOrWhiteSpace(field.Placeholder))
                {
                    pnlDnsFields.Children.Add(new TextBlock
                    {
                        Text = field.Placeholder,
                        Margin = new Thickness(0, 2, 0, 6),
                        FontSize = 11,
                        Foreground = TryFindResource("TextFillColorSecondaryBrush") as Brush
                            ?? SystemColors.GrayTextBrush
                    });
                }
            }
        }

        private void PopulateDnsFieldsFromCredential(LoadedDnsPlugin plugin, IReadOnlyDictionary<string, string> credentials)
        {
            var fields = plugin.Instance.GetCredentialFields().Where(field => _dnsFieldInputs.ContainsKey(field.Name)).ToList();
            var values = DnsCredentialFormValues.Resolve(fields, credentials);
            foreach (var field in fields)
            {
                _dnsFieldInputs[field.Name].Text = values[field.Name];
            }
        }

        private void ClearDnsFields(LoadedDnsPlugin plugin)
        {
            PopulateDnsFieldsFromCredential(plugin, new Dictionary<string, string>());
        }

        private Dictionary<string, string> CollectDnsCredentials(LoadedDnsPlugin plugin)
        {
            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var field in plugin.Instance.GetCredentialFields())
            {
                if (!_dnsFieldInputs.TryGetValue(field.Name, out var input))
                {
                    throw new InvalidOperationException($"Missing input for '{field.Label}'.");
                }

                var value = input.Text?.Trim() ?? string.Empty;
                if (field.IsRequired && string.IsNullOrWhiteSpace(value))
                {
                    throw new InvalidOperationException($"'{field.Label}' is required for plugin '{plugin.Metadata.DisplayName}'.");
                }

                values[field.Name] = value;
            }

            return values;
        }

        private async System.Threading.Tasks.Task RevokeSelectedCertificateAsync(CertificateModel cert)
        {
            try
            {
                Log($"⛔ Revoking {cert.Domain} via CA...");
                await _acmeService.RevokeCertificateAsync(cert);
                cert.Status = "Revoked";
                CertificateStorage.Save(_certificates);
                LoadCertificatesGrid();
                Log($"✅ Revoked {cert.Domain}");
            }
            catch (InvalidOperationException ex)
            {
                Log($"❌ Revoke failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Revoke Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (IOException ex)
            {
                Log($"❌ Revoke failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Revoke Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (HttpRequestException ex)
            {
                Log($"❌ Revoke failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Revoke Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (TaskCanceledException ex)
            {
                Log($"❌ Revoke failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Revoke Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (System.Security.Cryptography.CryptographicException ex)
            {
                Log($"❌ Revoke failed: {ex.Message}");
                MessageBox.Show(ex.Message, "Revoke Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void CheckForUpdates_Click(object sender, RoutedEventArgs e)
        {
            if (_isCheckingForUpdates)
            {
                return;
            }

            _isCheckingForUpdates = true;
            if (btnCheckForUpdates is not null)
            {
                btnCheckForUpdates.IsEnabled = false;
                btnCheckForUpdates.Content = "Checking...";
            }

            try
            {
                Log("🔎 Checking GitHub for a newer release...");
                var currentVersion = GetComparableApplicationVersion();
                using var httpClient = UpdateChecker.CreateHttpClient();
                var checker = new UpdateChecker(httpClient, currentVersion);
                var result = await checker.CheckAsync();

                Log(result.Status switch
                {
                    UpdateCheckStatus.UpdateAvailable => $"⬆️ Update available: {result.LatestVersion}",
                    UpdateCheckStatus.UpToDate => $"✅ App is up to date ({result.CurrentVersion})",
                    _ => $"⚠️ Update check: {result.Message}"
                });

                RestoreCheckForUpdatesButton();

                var dialog = new UpdateCheckWindow(result)
                {
                    Owner = this
                };
                dialog.ShowDialog();
            }
            catch (Exception ex) when (ex is HttpRequestException
                or TaskCanceledException
                or InvalidOperationException
                or IOException)
            {
                Log($"❌ Update check failed: {ex.Message}");
                MessageBox.Show(
                    "Could not check for updates. Check your internet connection and try again.",
                    "Check for updates",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            finally
            {
                RestoreCheckForUpdatesButton();
            }
        }

        private void RestoreCheckForUpdatesButton()
        {
            _isCheckingForUpdates = false;
            if (btnCheckForUpdates is null)
            {
                return;
            }

            btnCheckForUpdates.IsEnabled = true;
            btnCheckForUpdates.Content = "Check for updates";
        }

        private static string GetComparableApplicationVersion()
        {
            var display = GetApplicationVersionDisplay();
            return display.StartsWith('v') ? display[1..] : display;
        }

        private void ViewDnsSecrets_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var hasDnsSecrets = DnsSecretStorage.LoadAll().Any(entry => entry.Credentials is { Count: > 0 });
                var hasHttpCredentials = HttpUploadCredentialStore.List(CertificateStorage.Load()).Count > 0;
                if (!hasDnsSecrets && !hasHttpCredentials)
                {
                    MessageBox.Show(
                        "No DNS plugin secrets or HTTP upload credentials are currently stored.",
                        "Stored Secrets",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                    return;
                }

                var secretsWindow = new DnsSecretsWindow(_availablePlugins, _pluginFields)
                {
                    Owner = this
                };
                secretsWindow.ShowDialog();
            }
            catch (InvalidOperationException ex)
            {
                Log($"❌ Failed to open stored DNS secrets: {ex.Message}");
                MessageBox.Show($"Unable to open stored DNS secrets.\n\n{ex.Message}", "Stored DNS Secrets", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void SetMaxLogFileSizeInput(int sizeMb)
        {
            if (txtMaxLogFileSizeMb is null)
            {
                return;
            }

            txtMaxLogFileSizeMb.Value = sizeMb;
        }

        private void MaxLogFileSize_ValueChanged(object sender, NumberBoxValueChangedEventArgs e)
        {
            if (txtMaxLogFileSizeMb is null || txtMaxLogFileSizeMb.Value is not double rawValue)
            {
                return;
            }

            var sizeMb = (int)Math.Round(rawValue);
            if (sizeMb <= 0)
            {
                return;
            }

            var app = (App)Application.Current;
            if (app.MaxLogFileSizeMb == sizeMb)
            {
                return;
            }

            app.SetMaxLogFileSizeMb(sizeMb);

            if (_logManager != null)
            {
                _logManager.Dispose();
                _logManager = new LogManager(RuntimePaths.LogsDirectory, sizeMb);
            }

            Log($"📊 Log file size limit changed to {sizeMb} MB");
        }

        private void AppearanceTheme_Changed(object sender, SelectionChangedEventArgs e)
        {
            if (cmbAppearanceTheme?.SelectedItem is not ComboBoxItem selectedItem || selectedItem.Tag is not string themePreference)
            {
                return;
            }

            var app = (App)Application.Current;
            app.SetThemePreference(themePreference);
            Log($"🎨 Application theme changed to {themePreference}");
        }

        private void SetAppearanceThemeSelection(string themePreference)
        {
            if (cmbAppearanceTheme is null)
            {
                return;
            }

            foreach (var item in cmbAppearanceTheme.Items
                .OfType<ComboBoxItem>()
                .Where(item => item.Tag is string tag &&
                    string.Equals(tag, themePreference, StringComparison.OrdinalIgnoreCase)))
            {
                cmbAppearanceTheme.SelectedItem = item;
                return;
            }

            cmbAppearanceTheme.SelectedIndex = 0;
        }

        private void LoadPersistedLogs()
        {
            try
            {
                if (_logManager == null)
                    return;

                var logFiles = _logManager.GetAllLogFiles();
                if (logFiles.Length == 0)
                    return;

                var sb = new System.Text.StringBuilder();

                if (File.Exists(logFiles[0]))
                {
                    try
                    {
                        var content = File.ReadAllText(logFiles[0]);
                        sb.Append(content);
                    }
                    catch (IOException ex)
                    {
                        _logger?.LogWarning(ex, "Failed to read persisted log file due to I/O error: {LogFilePath}", logFiles[0]);
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        _logger?.LogWarning(ex, "Access denied while reading persisted log file: {LogFilePath}", logFiles[0]);
                    }
                    catch (System.Security.SecurityException ex)
                    {
                        _logger?.LogWarning(ex, "Security error while reading persisted log file: {LogFilePath}", logFiles[0]);
                    }
                }

                if (sb.Length > 0)
                {
                    txtLogs.Text = sb.ToString();
                    txtLogs.ScrollToEnd();
                }

                UpdateLogStatistics();
            }
            catch (IOException ex)
            {
                _logger?.LogWarning(ex, "I/O error occurred while loading persisted logs.");
            }
            catch (UnauthorizedAccessException ex)
            {
                _logger?.LogWarning(ex, "Access denied while loading persisted logs.");
            }
            catch (System.Security.SecurityException ex)
            {
                _logger?.LogWarning(ex, "Security error while loading persisted logs.");
            }
        }

        private void UpdateLogStatistics()
        {
            try
            {
                if (_logManager == null || txtLogStats == null)
                    return;

                var (fileCount, totalSize) = _logManager.GetLogStatistics();
                var sizeMb = totalSize / (1024.0 * 1024.0);
                var currentSizeMb = _logManager.GetCurrentLogFileSizeBytes() / (1024.0 * 1024.0);

                txtLogStats.Text = $"📊 Total: {totalSize:N0} bytes ({sizeMb:F2} MB) | Current: {currentSizeMb:F2} MB | Files: {fileCount}";
            }
            catch (IOException ex)
            {
                _logger?.LogWarning(ex, "I/O error occurred while updating log statistics.");
            }
            catch (UnauthorizedAccessException ex)
            {
                _logger?.LogWarning(ex, "Access denied while updating log statistics.");
            }
            catch (ObjectDisposedException ex)
            {
                _logger?.LogWarning(ex, "Log manager was disposed while updating log statistics.");
            }
        }

        private void ExportLogs_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (_logManager == null)
                {
                    MessageBox.Show("Log manager not initialized.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    return;
                }

                var dialog = new Microsoft.Win32.SaveFileDialog
                {
                    FileName = $"ACME_Logs_{DateTime.Now:yyyyMMdd_HHmmss}.txt",
                    DefaultExt = ".txt",
                    Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
                };

                if (dialog.ShowDialog() == true)
                {
                    _logManager.ExportLogs(dialog.FileName);
                    Log($"✅ Logs exported to {Path.GetFileName(dialog.FileName)}");
                    MessageBox.Show($"Logs exported successfully to:\n{dialog.FileName}", "Export Complete", MessageBoxButton.OK, MessageBoxImage.Information);
                }
            }
            catch (InvalidOperationException ex)
            {
                Log($"❌ Failed to export logs: {ex.Message}");
                MessageBox.Show($"Failed to export logs: {ex.Message}", "Export Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (IOException ex)
            {
                Log($"❌ Failed to export logs: {ex.Message}");
                MessageBox.Show($"Failed to export logs: {ex.Message}", "Export Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (UnauthorizedAccessException ex)
            {
                Log($"❌ Failed to export logs: {ex.Message}");
                MessageBox.Show($"Failed to export logs: {ex.Message}", "Export Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void ClearLogs_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (_logManager == null)
                {
                    MessageBox.Show("Log manager not initialized.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    return;
                }

                var confirmed = MessageBox.Show(
                    "Clear all log files? This action cannot be undone.",
                    "Clear Logs",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (confirmed == MessageBoxResult.Yes)
                {
                    _logManager.ClearLogs();
                    txtLogs.Text = string.Empty;
                    UpdateLogStatistics();
                    Log("✅ All logs cleared");
                }
            }
            catch (InvalidOperationException ex)
            {
                Log($"❌ Failed to clear logs: {ex.Message}");
                MessageBox.Show($"Failed to clear logs: {ex.Message}", "Clear Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (IOException ex)
            {
                Log($"❌ Failed to clear logs: {ex.Message}");
                MessageBox.Show($"Failed to clear logs: {ex.Message}", "Clear Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            catch (UnauthorizedAccessException ex)
            {
                Log($"❌ Failed to clear logs: {ex.Message}");
                MessageBox.Show($"Failed to clear logs: {ex.Message}", "Clear Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }
}
