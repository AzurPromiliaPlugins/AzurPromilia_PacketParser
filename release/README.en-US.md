# Azur Promilia Plugin Platform for Windows x64

[简体中文](README.md) · **English (US)**

The platform provides decoded network packets to plugins from live capture or saved replays. It keeps privileged capture operations in the core process and runs plugin code under a standard Windows user token.

The platform supports the mainland China client. Support for the **Taiwan/Hong Kong/Macau**, **Japan**, and **Korea** clients is **experimental**. Some packets may be missing or decode incorrectly on these clients.

Live capture requires administrator rights. Keep the capture program in a folder that plugins cannot modify, so approving the Windows prompt runs the files you installed. Plugin DLLs can stay in your user folder.

Verify the Windows ZIP against `SHA256SUMS`, then extract the entire archive. Keep both EXEs, `_runtime`, `AzurCapture.dll` and `AzurCaptureInjector.exe` together. Any folder works, including one under your user profile. Windows 10 or 11 x64, .NET Framework 4.8 and the x64 Visual C++ v14 runtime are supported. [Microsoft runtime downloads](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170)

Open `AzurPromilia_PacketParser.exe`. **Open replay…** reads a saved capture without a UAC prompt. **Start** requests administrator access for live capture. Approve the Windows prompt to run the elevated parser from the same folder with your selected plugins. Cancelling keeps the window open for replay.

Download each plugin from its GitHub repository. [Radar](https://github.com/AzurPromiliaPlugins/AzurPromilia_Radar_Plugin) · [Damage Counter](https://github.com/AzurPromiliaPlugins/AzurPromilia_Damage_Plugin)

**Start live capture before launching the game.** If the game is already running, close it first. Leave **Game PID** blank, click **Start**, and approve the Windows prompt if it appears. Launch Azur Promilia when the Parser shows **Waiting for Azur Promilia…**.

For live capture, **Start** launches the provider bundled in this archive. The provider injects a DLL to read message bodies inside the game client, where they are available in plaintext. Traffic captured from the network contains encrypted payloads. The DLL sends copies to the parser over a local named pipe.

> [!WARNING]
> **Use live capture at your own risk.** The mainland publisher prohibits third-party tools during play and may freeze or ban accounts. Loading a DLL into the game process can also cause instability. **Open replay…** reads saved captures offline. [Publisher's fair-play notice](https://www.taptap.cn/moment/874001843280152587?group_id=742423)

Run these replay commands from a standard-user PowerShell window in the installation directory.

```powershell
.\AzurPromilia_PacketParser.exe --help
.\AzurPromilia_PacketParser.exe --replay .\session.capture
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Damage_Plugin
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Radar_Plugin
```

Use **Add DLL…** to select a trusted external plugin. If Windows marked it as downloaded, the platform offers to unblock that DLL before adding it. For a plugin already in the list, select it and click **Unblock DLL…**. Check the plugin to enable it. Plugin models, windows and native DLLs run under a standard-user token and can access that user's files. The parser excludes account packets and strips known account fields from gameplay records. Logs still contain player information. Choose a private folder for logs and use **Clear** to turn logging off.

The matching `-source.zip` contains the source code, SDK guide and build scripts. Compare the downloaded archive hashes against `SHA256SUMS` from the same release. The root of each archive includes `LICENSE` and `THIRD_PARTY.md`.
