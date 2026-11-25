using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

// All payloads are embedded at build time. Registering the manifest makes
// the module discoverable. Only Firefox's PKCS #11 API enables trust.
public static class FirefoxModules
{
    const string Keys = @"Software\Mozilla\PKCS11Modules\";
    const string LegacyModule = "ru_ca_switch";
    const string LegacyDllHash = "a8ee3b294f708caa0b2ca8258c149722f8800789168521c41c555f548fd9ecdb";
    static readonly Assembly Package = typeof(FirefoxModules).Assembly;
    static readonly string[] Manifests = Package.GetManifestResourceNames()
        .Where(name => name.EndsWith(".json", StringComparison.Ordinal)).OrderBy(name => name).ToArray();

    static byte[] Payload(string name)
    {
        using (var input = Package.GetManifestResourceStream(name))
        using (var output = new MemoryStream())
        {
            input.CopyTo(output);
            return output.ToArray();
        }
    }

    static bool KnownFile(string path)
    {
        string name = Path.GetFileName(path);
        var data = File.ReadAllBytes(path);
        if (data.SequenceEqual(Payload(name))) return true;
        if (name != LegacyModule + ".dll") return false;
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "")
                .Equals(LegacyDllHash, StringComparison.OrdinalIgnoreCase);
    }

    static string RegisteredPath(RegistryKey user, string name)
    {
        using (var key = user.OpenSubKey(Keys + Path.GetFileNameWithoutExtension(name)))
            return key == null ? null : (key.GetValue("") as string ?? "");
    }

    static bool SamePath(string first, string second)
    {
        return String.Equals(first, second, StringComparison.OrdinalIgnoreCase);
    }

    // Keep the existing DLL at the exact path already loaded by old profiles.
    public static string Folder(RegistryKey user, string defaultFolder)
    {
        var legacy = RegisteredPath(user, LegacyModule + ".json");
        if (legacy == null || SamePath(legacy, Path.Combine(defaultFolder, LegacyModule + ".json")))
            return defaultFolder;
        if (!Path.IsPathRooted(legacy) || Path.GetFileName(legacy) != LegacyModule + ".json"
            || !File.Exists(legacy) || !KnownFile(legacy))
            throw new IOException("Путь к прежнему модулю не опознан: " + legacy);
        return Path.GetDirectoryName(legacy);
    }

    static void Check(RegistryKey user, string folder)
    {
        foreach (var name in Manifests)
        {
            var path = RegisteredPath(user, name);
            if (path != null && !SamePath(path, Path.Combine(folder, name)))
                throw new IOException("В Firefox зарегистрирован другой путь: " + path);
        }
        foreach (var name in Package.GetManifestResourceNames())
        {
            var path = Path.Combine(folder, name);
            if (File.Exists(path) && !KnownFile(path))
                throw new IOException("Содержимое файла отличается от пакета: " + path);
        }
    }

    public static void Install(RegistryKey user, string folder)
    {
        Check(user, folder);
        Directory.CreateDirectory(folder);
        var addedFiles = new List<string>();
        var addedKeys = new List<string>();
        try
        {
            foreach (var name in Package.GetManifestResourceNames())
            {
                var path = Path.Combine(folder, name);
                if (File.Exists(path)) continue;
                string staging = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".tmp");
                try
                {
                    File.WriteAllBytes(staging, Payload(name));
                    File.Move(staging, path);
                    addedFiles.Add(path);
                }
                finally { File.Delete(staging); }
            }
            foreach (var name in Manifests)
            {
                if (RegisteredPath(user, name) != null) continue;
                string subkey = Keys + Path.GetFileNameWithoutExtension(name);
                using (var key = user.CreateSubKey(subkey))
                {
                    addedKeys.Add(subkey);
                    key.SetValue("", Path.Combine(folder, name), RegistryValueKind.String);
                }
            }
        }
        catch
        {
            foreach (var key in addedKeys) user.DeleteSubKey(key, false);
            foreach (var file in addedFiles) File.Delete(file);
            throw;
        }
    }

    public static void Remove(RegistryKey user, string folder)
    {
        Check(user, folder);
        // Remove DLLs first. A DLL in use will fail while its manifest is still registered.
        foreach (var name in Manifests)
        {
            var dll = Path.Combine(folder, Path.ChangeExtension(name, ".dll"));
            if (File.Exists(dll)) File.Delete(dll);
            user.DeleteSubKey(Keys + Path.GetFileNameWithoutExtension(name), false);
            var manifest = Path.Combine(folder, name);
            if (File.Exists(manifest)) File.Delete(manifest);
        }
        foreach (var name in Package.GetManifestResourceNames().Where(n => n.EndsWith(".cer")))
        {
            var path = Path.Combine(folder, name);
            if (File.Exists(path)) File.Delete(path);
        }
    }
}

static class Program
{
    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        const string title = "Модуль сертификатов для Firefox";
        using (var mutex = new Mutex(false, @"Local\FirefoxCertificateSwitcherSetup"))
        using (var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64))
        using (var window = new Form())
        {
            try
            {
                try
                {
                    if (!mutex.WaitOne(0)) { MessageBox.Show("Установщик уже открыт.", title); return; }
                }
                catch (AbandonedMutexException) { }
                string folder = FirefoxModules.Folder(user, Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FirefoxCertificateSwitcher"));
                window.Text = title;
                window.AutoScaleMode = AutoScaleMode.Dpi;
                window.Font = SystemFonts.MessageBoxFont;
                window.StartPosition = FormStartPosition.CenterScreen;
                window.FormBorderStyle = FormBorderStyle.FixedDialog;
                window.MaximizeBox = window.MinimizeBox = false;
                window.ClientSize = new Size(480, 168);
                window.Controls.Add(new Label { Text = "Компонент для текущего пользователя Windows. Доверие включается кнопкой расширения в Firefox.", AutoSize = false, Bounds = new Rectangle(16, 16, 448, 40) });
                window.Controls.Add(new TextBox { Text = folder, ReadOnly = true, Bounds = new Rectangle(16, 64, 448, 28) });
                var install = new Button { Text = "Установить", Bounds = new Rectangle(16, 116, 130, 32) };
                var remove = new Button { Text = "Удалить", Bounds = new Rectangle(156, 116, 100, 32) };
                var close = new Button { Text = "Закрыть", Bounds = new Rectangle(364, 116, 100, 32), DialogResult = DialogResult.Cancel };
                window.Controls.AddRange(new Control[] { install, remove, close });
                window.AcceptButton = install;
                window.CancelButton = close;
                install.Click += delegate {
                    try {
                        FirefoxModules.Install(user, folder);
                        MessageBox.Show(window, "Готово. Теперь откройте расширение в Firefox.", title);
                        window.Close();
                    } catch (Exception e) { MessageBox.Show(window, e.Message, title); }
                };
                remove.Click += delegate {
                    if (MessageBox.Show(window, "Выключите модули во всех профилях Firefox перед удалением. Удалить компонент?",
                        title, MessageBoxButtons.OKCancel) != DialogResult.OK) return;
                    try {
                        FirefoxModules.Remove(user, folder);
                        MessageBox.Show(window, "Компонент удалён.", title);
                        window.Close();
                    } catch (Exception e) { MessageBox.Show(window, e.Message, title); }
                };
                Application.Run(window);
            }
            catch (Exception e) { MessageBox.Show(e.Message, title); }
        }
    }
}
