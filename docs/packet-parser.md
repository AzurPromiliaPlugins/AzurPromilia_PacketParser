# Azur Promilia Packet Parser

The parser decodes Azur Promilia records into JSON Lines. Taiwan, Japan and Korea support is experimental. **Start** requests administrator access for live capture. The elevated Parser starts the publisher through the installed provider. **Open replay…** reads saved frames under a standard account.

## Running

Open the executable, check the desired plugins and click **Start** or **Open replay…**. Leave **Game PID** blank for the provider's normal startup workflow. **Stop** closes this run. The publisher can deliver frames to multiple parser sessions with separate packet subscriptions.

Live capture needs both provider files beside the parser. The parser starts `AzurCaptureInjector.exe`, which waits for a new game and maps `AzurCapture.dll` into it without registering a Windows loader module; the parser then reads the publisher pipe directly. A filled **Game PID** skips injection and attaches to a game that already runs the publisher.

```powershell
.\dist\AzurPromilia_PacketParser.exe --replay .\session.capture
.\dist\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Damage_Plugin
```

In a live run the parser requests the union of its plugins' directional packet routes. `--message-id` narrows that selection. With an empty plugin selection, specify individual message IDs to preview. The mainland publisher warns that use of third-party tools during play may incur account penalties. Each user is responsible for their live session. [Publisher notice](https://www.taptap.cn/moment/874001843280152587?group_id=742423)

## Packet diagnostics

Account traffic is excluded in both directions, including during diagnostic recording,
explicit message selection and replay. This covers login/logout, game entry with
credentials, session keys, platform-account queries and account telemetry.
Player sync, character IDs, names, world state, combat and purchase events remain
available. The parser removes known account fields from mixed player records
before emitting events, saving JSON bodies or writing diagnostic recordings.
Malformed mixed records are treated as a gap instead of saving unverifiable bytes.
Unknown message types can contain private data. Existing recordings are never
rewritten. Keep them private.

To record all eligible inbound and outbound packets, choose a packet log folder,
check **Diagnostic capture**, and press **Start**. The parser starts the publisher through its installed provider.

You can also check or uncheck **Diagnostic capture** during a live run.
Each time you turn it on, the parser starts a new `diagnostic-*.capture` file in the selected folder.
Turning it off closes that file and resumes the regular packet log. Loaded plugins continue running.
Use **Open replay…** to inspect or export a saved capture.

```powershell
.\dist\AzurPromilia_PacketParser.exe --diagnostic-capture-dir .\logs
.\dist\AzurPromilia_PacketParser.exe --replay .\logs\diagnostic-session.capture --packet-log-dir .\logs
```

The folder must already exist. In diagnostic mode, `--message-id` filters
decoded output and plugin events. The binary file still records every eligible
packet and preserves capture gaps and input-loss notices. If a plugin fails while
processing a packet, the parser reports the error, stops sending events to plugins,
and continues recording. Replay returns a failure status for an input-loss notice.

In the **Packet log folder** row, click **Choose folder…** before clicking
**Start** or **Open replay…**. Browse to a folder or paste its path into the
Windows dialog. The parser remembers the folder when you reopen it, creates a new
`packets-*.jsonl` file there for each run, and displays its name in the status bar.
Use **Clear** to turn logging off and clear the saved folder. The log records
packets even while plugins run.
On the command line, use `--packet-log-dir DIRECTORY` for automatic naming or
`--packet-log FILE` to supply a filename.

```powershell
.\dist\AzurPromilia_PacketParser.exe --replay .\session.capture --packet-log-dir .\logs
```

Each packet occupies one compact JSON line with its sequence number, timestamp
in nanoseconds, direction (`1` client to server, `2` server to client), message
ID, body size and complete Base64 body. Typed packets also include the Protobuf
type and decoded fields. Untyped packets and decode errors still include their
bodies. Capture gaps and errors appear as separate records. Bodies retain their original bytes unless known account fields are removed. `--message-id` filters packet rows
in the log as well as parser output.

## Plugins

Without `--plugin`, each event is printed as JSON. A `packet` event contains
`sequence`, `timestamp_ns`, `direction`, `message_id`, the Protobuf `type`, and
`fields`. Unknown contracts become `untyped_packet`, malformed typed records
become `packet_error`, lost data becomes `capture_gap`/`capture_error`.

Native plugins use [packet_plugin.h](../packet_plugin.h). Export
`AzurPacketPluginRoutes` with a static array of `AzurPacketRoute` entries for
live capture. The standard-user worker checks the ABI version, starts each DLL, and passes
events for its declared routes with a typed header and a callback for unsigned
scalar fields. Older plugins without a declaration can still process replays.
At end of input the parser asks each plugin
to emit its final results and stops it. Plugin output replaces the JSON stream on
stdout, so pass explicit paths to DLLs you trust.

Put plugin DLLs in the distribution's `plugins` folder or add one through
**Add DLL…**. The parser remembers the selected plugins. Check or uncheck a
plugin during capture to update subscriptions and release the DLL on unload.
On the command line, use `--plugin <filename stem>` for installed plugins or
pass a DLL path. Use `--plugin-windows` to open all supported plugin windows.

Managed plugins implement the [shared contract](../plugin_sdk/README.md). Each
DLL embeds its own models, data and UI. The generic loader uses its declared
routes and forwards its output and view updates.

## Plugin privileges

The desktop starts with the caller's token. **Start** requests UAC when the caller is a standard user; the elevated parser runs from the same folder and starts the publisher. The parser works from any folder. Because that folder may be writable by the same standard user, a plugin that can replace the parser would run with administrator rights after the next approval; keep the parser in a folder only trusted accounts can write when loading third-party plugins. The separate `plugins` directory can contain standard-user plugins. Replay works directly from the ZIP. Source-launcher mode requires a standard-user shell.

The elevated parser starts the provider beside it. On each connection it verifies the publisher's process ID and explicitly allows identification only. The publisher can identify the caller without acting with its administrator rights. Decoded events go to a standard-user worker over a local authenticated connection. The worker loads native plugin code and managed models and launches managed plugin windows. If Windows cannot provide a suitable token, plugin startup fails.

## Build and test

Run `.\build_analyzer.ps1` from the repository root. Use `python -m pip install -r requirements.txt` for tests and `python -B -m unittest discover -s tests` to run them. The [repository README](../README.md) covers the release build. The [SDK guide](../plugin_sdk/README.md) contains the plugin contracts and a working example.
