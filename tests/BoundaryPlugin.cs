using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace AzurPacketPlugin
{
    public static class Entry
    {
        public static string Describe()
        {
            using (var id = WindowsIdentity.GetCurrent())
            using (var p = Process.GetCurrentProcess())
            using (var reader = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("model.py")))
            {
                var token = p.Id + "," + (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator) ? "1" : "0");
                var resources = new Dictionary<string, string> {
                    { "token.txt", Convert.ToBase64String(Encoding.ASCII.GetBytes(token)) },
                    { "model.py", Convert.ToBase64String(Encoding.UTF8.GetBytes(reader.ReadToEnd())) }
                };
                return new JavaScriptSerializer().Serialize(new { version = 1, model = "model", resources = resources });
            }
        }
        public static void Run(bool live) {}
    }
}
