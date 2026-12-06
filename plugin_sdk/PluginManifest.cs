using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Web.Script.Serialization;

namespace AzurPacketPlugin
{
    internal static class PluginManifest
    {
        public static string Describe(Assembly assembly, string model, bool defaultWindow)
        {
            var resources = new Dictionary<string, string>();
            foreach (var name in assembly.GetManifestResourceNames())
            {
                using (var input = assembly.GetManifestResourceStream(name))
                using (var buffer = new MemoryStream())
                {
                    input.CopyTo(buffer);
                    resources.Add(name, Convert.ToBase64String(buffer.ToArray()));
                }
            }
            return new JavaScriptSerializer().Serialize(new
            {
                version = 1, model = model, default_window = defaultWindow, resources = resources,
            });
        }
    }
}
