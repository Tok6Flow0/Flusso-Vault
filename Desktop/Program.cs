using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;

namespace Vault;

internal sealed class App : Application
{
    private static VaultWindow? window;
    private static string? initial;

    [STAThread]
    public static int Main(string[] args)
    {
        using var activation = new Activation();
        try
        {
            if (!activation.StartAsync(args, url => Dispatcher.UIThread.Post(() =>
                {
                    if (window == null) initial = url;
                    else window.Receive(url);
                })).GetAwaiter().GetResult()) return 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            Console.Error.WriteLine("Could not open Vault. Check your private application directory and any running instance.");
            return 1;
        }
        return AppBuilder.Configure<App>().UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }

    public override void Initialize()
    {
        Styles.Add(new FluentTheme());
        RequestedThemeVariant = ThemeVariant.Light;
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime lifetime)
        {
            lifetime.MainWindow = window = new VaultWindow();
            if (initial != null) window.Opened += (_, _) => window.Receive(initial);
        }
        base.OnFrameworkInitializationCompleted();
    }
}
