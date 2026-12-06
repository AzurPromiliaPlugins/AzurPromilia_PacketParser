using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

internal enum PluginLoadState
{
    Disabled,
    Enabled,
    Removed,
}

internal sealed class PluginSettings
{
    private readonly LocalSettingsFile file;

    public PluginSettings(string directory = null)
    {
        file = new LocalSettingsFile("plugins.tsv", directory);
    }

    public Dictionary<string, PluginLoadState> Load()
    {
        var preferences = new Dictionary<string, PluginLoadState>(StringComparer.OrdinalIgnoreCase);
        using (var input = new StringReader(file.Load()))
        {
            for (var line = input.ReadLine(); line != null; line = input.ReadLine())
            {
                var columns = line.Split('\t');
                PluginLoadState state;
                if (columns.Length == 2 && columns[1].Length > 0 &&
                    Enum.TryParse(columns[0], out state) && Enum.IsDefined(typeof(PluginLoadState), state))
                    preferences[columns[1]] = state;
            }
        }
        return preferences;
    }

    public void Save(IEnumerable<KeyValuePair<string, PluginLoadState>> preferences)
    {
        file.Save(String.Join(Environment.NewLine,
            preferences.Select(entry => entry.Value.ToString() + "\t" + entry.Key)));
    }
}
