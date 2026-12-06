internal static class PluginDownloadMarkTest
{
    private static int Main(string[] args)
    {
        using (var mark = PluginDownloadMark.Open(args[0]))
        {
            if (mark == null)
                return 1;
            if (args[1] == "unblock")
                mark.Unblock();
        }
        return 0;
    }
}
