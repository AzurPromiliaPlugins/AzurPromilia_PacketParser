using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;

internal static class LocalText
{
    public const string EnvironmentKey = "AZUR_PROMILIA_LANGUAGE";
    public static readonly string[] Languages = { "en", "zh-CN", "zh-TW", "ja", "ko", "th", "id", "vi" };
    public static readonly string[] LanguageNames = { "English", "简体中文", "繁體中文", "日本語", "한국어", "ไทย", "Bahasa Indonesia", "Tiếng Việt" };

    private static Dictionary<string, string> strings;
    public static string Language { get; private set; }

    static LocalText()
    {
        Select(Environment.GetEnvironmentVariable(EnvironmentKey));
    }

    public static string Normalize(string name)
    {
        if (String.IsNullOrWhiteSpace(name)) return null;
        name = name.Trim().Replace('_', '-').ToLowerInvariant();
        if (name == "zh-hant" || name.StartsWith("zh-hant-") || name == "zh-tw" || name == "zh-hk" || name == "zh-mo")
            return "zh-TW";
        var language = name.Split('-')[0];
        if (language == "zh") return "zh-CN";
        return Array.IndexOf(Languages, language) >= 0 ? language : null;
    }

    public static void Select(string name)
    {
        Language = Normalize(name) ?? "en";
        strings = new Dictionary<string, string>(StringComparer.Ordinal);
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("interface.tsv"))
        {
            if (stream == null) return;
            using (var reader = new StreamReader(stream))
            {
                var column = Array.IndexOf(reader.ReadLine().Split('\t'), Language);
                string line;
                while (column > 0 && (line = reader.ReadLine()) != null)
                {
                    var fields = line.Split('\t');
                    if (column < fields.Length && fields[column].Length > 0)
                        strings.Add(fields[0], fields[column]);
                }
            }
        }
    }

    public static string Text(string english)
    {
        string value;
        return strings.TryGetValue(english, out value) ? value : english;
    }

    public static string Format(string english, params object[] args)
    {
        return String.Format(CultureInfo.CurrentCulture, Text(english), args);
    }
}
