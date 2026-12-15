# Azur Promilia Plugin Platform

[简体中文](README.md) · **English (US)**

[![Total downloads](https://img.shields.io/github/downloads/AzurPromiliaPlugins/AzurPromilia_PacketParser/total.svg)](https://github.com/AzurPromiliaPlugins/AzurPromilia_PacketParser/releases)

This Windows x64 platform provides Azur Promilia plugins with decoded network packets from live capture and saved replays. Plugins use a shared SDK to declare which messages they need.

| Release repository | Windows file |
| --- | --- |
| [Plugin Platform](docs/packet-parser.md) | `AzurPromilia_PacketParser.exe` |
| [Damage Counter](https://github.com/AzurPromiliaPlugins/AzurPromilia_Damage_Plugin) | `AzurPromilia_Damage_Plugin.dll` |
| [Radar](https://github.com/AzurPromiliaPlugins/AzurPromilia_Radar_Plugin) | `AzurPromilia_Radar_Plugin.dll` |

## Regional support

The platform supports the mainland China client. Support for the **Taiwan/Hong Kong/Macau**, **Japan**, and **Korea** clients is **experimental**. Some packets may be missing or decode incorrectly on these clients.

## Plugin privilege control

Live capture requires administrator rights. The capture process runs elevated while plugins run under a standard Windows user token in separate processes. The parser can live in any folder now, so keep it where plugins cannot write when you load third-party DLLs: a plugin that can replace the parser would run with administrator rights the next time you approve the Windows prompt. A folder only your Windows account can write is sufficient, and plugin DLLs can stay in your user folder.

The platform was built to separate the privileges needed for live capture from those granted to plugins. The core process handles privileged capture operations, including starting the native provider. Plugin models, native DLLs, and windows run in separate processes under a standard Windows user token and receive decoded packet events. If the platform cannot start a worker with that token, it refuses to load plugins. Plugins can access the current user's files and network, so enable only DLLs you trust. [Technical details](docs/packet-parser.md#plugin-privileges)

## Why live capture needs injection

The game encrypts the network traffic that this parser needs. Capturing that traffic from the network gives the parser ciphertext, which it cannot interpret as Protobuf messages. The live capture provider injects a DLL into the game process to read incoming message bodies after the client decrypts them and outgoing bodies before the client encrypts them. The DLL sends copies of those bodies to the parser over a local named pipe. The parser and its plugins run outside the game process.

> [!WARNING]
> **Use live capture at your own risk.** The mainland publisher prohibits using third-party tools during play and may freeze or ban accounts. Loading a DLL into the game process can also cause instability, particularly after a game update. For offline analysis, **Open replay…** reads an existing `.capture` file directly. [Publisher's fair-play notice](https://www.taptap.cn/moment/874001843280152587?group_id=742423)

## Install on Windows

1. Download the Windows x64 ZIP and `SHA256SUMS` from the same release. In PowerShell, use `Get-FileHash .\<downloaded-file>.zip -Algorithm SHA256` and compare its hash with the row for the ZIP.
2. Extract the entire ZIP. Keep both EXEs, `_runtime`, `AzurCapture.dll` and `AzurCaptureInjector.exe` together. Any folder works, including one under your user profile; **Start** requests administrator access for live capture.
3. Use Windows 10 or 11 x64 with .NET Framework 4.8 and the Microsoft Visual C++ v14 x64 runtime. The packaged parser includes its private Python runtime and the native capture provider, so no separate provider install is required. [Microsoft runtime downloads](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170)
4. Download the plugin from its own release repository, verify its ZIP against the plugin's `SHA256SUMS`, and extract it. Open the platform and use **Add DLL…** to select the DLL. If Windows marked it as downloaded, the platform offers to unblock the selected DLL. Approve only if you trust its source, then check the plugin to enable it.

If you copied a plugin into `plugins` or already added it, select its entry and click **Unblock DLL…**. The action removes the download mark from that DLL. To use the command line, unblock the trusted DLL in its Windows file properties before loading it.

## Use

Select your plugins. **Open replay…** reads a saved `.capture` file without a UAC prompt. **Start** requests administrator access for live capture. Approving the Windows prompt opens the elevated Parser in the same folder with your selections and starts the publisher. Cancelling leaves the original window open and capture stopped. An already elevated Parser starts capture immediately. **Stop** ends the run.

**Start live capture before launching the game.** If the game is already running, close it first. Leave **Game PID** blank, click **Start**, and approve the Windows prompt if it appears. Launch Azur Promilia when the Parser shows **Waiting for Azur Promilia…**.

Run these replay commands from a standard-user PowerShell window in the install directory. An interactive live command requests UAC and continues in a separate administrator console. For redirected input or output, launch the Parser from an administrator terminal so your script keeps its streams.

```powershell
.\AzurPromilia_PacketParser.exe --help
.\AzurPromilia_PacketParser.exe --replay .\session.capture
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Damage_Plugin
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Radar_Plugin
```

Repeat `--plugin` to combine plugins. Damage Counter emits summaries in the console. Use `--plugin-windows` to open its overlay. Radar opens its window by default. Replay windows remain available for review until closed.

Packet logging is optional. Set **Packet log folder** to a private, writable directory. Login, session key and dedicated account packets are excluded. Gameplay packets still contain player information. Keep logs and old recordings private. In the development checkout, use `LocalArtifacts/diagnostics/packets/`. [Packet diagnostics](docs/packet-parser.md#packet-diagnostics)

## Build

Use Windows x64, PowerShell, Python 3.10 or later for the build scripts, and the x64 .NET Framework 4.x compiler. The runtime builder retrieves the official CPython archive and Protobuf wheel listed in `runtime-lock.json` and verifies their SHA-256 hashes. Set `AZUR_RELEASE_CACHE` to a directory containing those pinned downloads for an offline build. The live-capture provider additionally requires the Visual Studio x64 C++ build tools.

```powershell
.\build_analyzer.ps1
.\hook\build.ps1 -Test
python -B .\release\package.py
```

The first command builds the parser in `dist/`. The second builds the provider and injector helper in `hook/`, writes `AzurCapture.dll` and `AzurCaptureInjector.exe` to `dist/`, and runs the native offline checks; omit `-Test` to build only, or pass `-DistributionDirectory` to install beside a parser in another folder. The third command builds the parser's public Windows and matching source ZIPs from the reviewed source inventory and writes their checksums under `dist/releases/<version>/`; the Windows ZIP includes the compiled provider, and the source ZIP includes its build script and sources. Either a Git checkout or the matching source ZIP can be used. Build and package the plugins in their respective repositories. Provider details are in [hook/README.md](hook/README.md).

The parser build packages the compiled descriptor and directional message map from `protocol/`. Plugin authors can use the map to look up an ID and its payload type, then find the fields in the shared protocol schema beside it. [Message map](protocol/message-id-map.csv) · [Schema entry point](protocol/azur_promilia.proto)

## Test

Install the pinned Python test dependency with the same interpreter used to run the tests.

```powershell
python -m pip install -r .\requirements.txt
python -B -m unittest discover -s .\tests
```

From an x64 Visual Studio developer shell, run `python -B release/verify_download.py <windows-zip> --with-boundary`. It checks Explorer extraction, the bundled provider files, downloaded DLL handling, refusal of standard-user live capture, and plugin loading and shutdown during replay. Pass `--require-elevated` to also exercise elevated publisher startup with two synthetic packets; run it in an elevated developer shell on an interactive Windows desktop with UAC enabled.

## Develop a plugin

The [SDK guide](plugin_sdk/README.md) documents the managed and native contracts, subscriptions, lifecycle and a buildable synthetic replay example.

## License and source

Project-owned code and the SDK use GNU AGPL version 3 only (`AGPL-3.0-only`). [License](LICENSE)
