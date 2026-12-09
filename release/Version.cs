using System.Reflection;

[assembly: AssemblyVersion(ReleaseVersion.Number + ".0")]
[assembly: AssemblyFileVersion(ReleaseVersion.Number + ".0")]
[assembly: AssemblyInformationalVersion(ReleaseVersion.Number)]

internal static class ReleaseVersion
{
    internal const string Number = "0.1.1";
}
