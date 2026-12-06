using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows.Forms;

internal static class LanguageMenu
{
    private static readonly LocalSettingsFile Settings = new LocalSettingsFile("language.txt");

    public static void Initialize()
    {
        var language = LocalText.Normalize(Environment.GetEnvironmentVariable(LocalText.EnvironmentKey));
        if (language == null)
        {
            try { language = LocalText.Normalize(Settings.Load()); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        LocalText.Select(language ?? CultureInfo.CurrentUICulture.Name);
        Environment.SetEnvironmentVariable(LocalText.EnvironmentKey, LocalText.Language);
    }

    public static MenuStrip Create(Form window)
    {
        var menu = new MenuStrip { AutoSize = true, Dock = DockStyle.Top };
        var languages = new ToolStripMenuItem(LocalText.Text("Language"));
        menu.Items.Add(languages);
        for (var i = 0; i < LocalText.Languages.Length; ++i)
        {
            var locale = LocalText.Languages[i];
            var item = new ToolStripMenuItem(LocalText.LanguageNames[i]) { Checked = locale == LocalText.Language };
            item.Click += delegate
            {
                try { Settings.Save(locale); }
                catch (Exception error)
                {
                    if (!(error is IOException || error is UnauthorizedAccessException || error is Win32Exception)) throw;
                    MessageBox.Show(window, LocalText.Format("Could not save the language. {0}", error.Message), languages.Text);
                    return;
                }
                foreach (ToolStripMenuItem choice in languages.DropDownItems)
                    choice.Checked = choice == item;
                if (locale != LocalText.Language)
                    MessageBox.Show(window, LocalText.Text("Reopen the application to apply the language."), languages.Text);
            };
            languages.DropDownItems.Add(item);
        }
        return menu;
    }
}
