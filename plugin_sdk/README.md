# Packet Parser plugin SDK

Plugins are Windows x64 DLLs. A managed plugin packages a Python model and an
optional .NET Framework WinForms UI. A native plugin implements the C ABI and
runs inside the standard-user plugin worker. A plugin owns its packet routes, model, UI,
and resources and can be built independently of the parser.

For parser installation and builds, see the [release README](../README.md).
The buildable example below shows how to
package real managed plugins.

The SDK source and examples use AGPL-3.0-only. Managed models, UI assemblies and native plugins execute under a non-elevated Windows token. Only enable plugins from publishers you trust. [Project license](../LICENSE) · [Component notices](../THIRD_PARTY.md)

## Packet routes and events

Declare each route as a pair of direction and message ID. Direction `1` is
client to server and direction `2` is server to client. IDs range from `1` to
`65535`. Look up the ID and Protobuf type for each direction in the published map. [Directional message map](../protocol/message-id-map.csv)

In a normal live run, the parser requests the union of enabled plugin routes.
In both live runs and replays, each plugin receives records that match its
declaration. Use `--message-id` to narrow input by ID. Capture-level events
go to all loaded plugins.

| Event `kind` | Fields and meaning |
| --- | --- |
| `packet` | `direction`, `message_id`, `sequence`, `timestamp_ns`, Protobuf `type`, and decoded `fields`. |
| `untyped_packet` | Packet metadata and `body_size` when the parser lacks a unique payload type for the route. |
| `packet_error` | Packet metadata and an `error` string when the body fails to decode. |
| `capture_gap` | Missing input. Stream gap events carry `sequence` and `dropped`. A state retention gap can omit `sequence`. |
| `capture_error` | An `error` string for a stream failure or reported input loss. |

The JSON `timestamp_ns` is a decimal string. Protobuf fields retain their
schema names and 64-bit integer fields can also arrive as decimal strings.
Handle absent fields and mark results incomplete after input loss. To inspect
raw bodies alongside decoded fields, replay with `--packet-log-dir` and read
the resulting JSON Lines file.

## Managed plugin contract

Build a .NET Framework DLL with these public static methods on
`AzurPacketPlugin.Entry`.

- `string Describe()` returns a version 1 JSON object containing `model`,
  `default_window`, and `resources`. The model name omits the `.py`
  extension. [PluginManifest.cs](PluginManifest.cs) builds the object from the
  DLL's embedded resources and base64-encodes their contents.
- `void Run(bool live)` runs on an STA thread in
  `AzurPacketPluginHost.exe` when a window is requested. Read view updates
  as UTF-8 JSON Lines from `Console.In` and marshal UI updates onto the
  UI thread. After a successful replay the parser stays open while plugin
  windows display their final view. A plugin with no window can use an
  empty method.

The model module exposes a `Plugin(live, resources, emit, view)` class.
`live` distinguishes capture from replay and `resources` maps embedded
filenames to bytes. The worker runs the model with the bundled Python runtime.
Embed Python files with names such as `helper.py` and use relative imports
such as `from .helper import parse`.

- Declare `packet_routes` with up to 4,096 distinct pairs. An empty
  collection subscribes to zero packet routes.
- Process each event in `dispatch(event)`. Use `emit(value)` to write
  JSON-serializable output to the parser's stdout and
  `view(value, replace=True)` for a complete UI snapshot that supersedes
  a queued snapshot. Keep any state required for final results in the model.
- Use `finish()` to emit final results at the end of a run. An unload can
  happen during a run, so handle that lifecycle separately from finalization.
- Set `retain_on_unload = True` and implement `restore(previous)` if a
  reloaded model should recover compatible state. The retained model can
  still receive matching events supplied by other subscriptions. A loss
  of route coverage generates a capture-gap event for the retained model.

The desktop launcher requests plugin windows. From the CLI, the host starts
the UI when `default_window` is true or `--plugin-windows` is supplied.
Unloading the plugin, stopping the run, or exiting the parser closes its
window process.

## Build and replay a minimal managed plugin

This example counts decoded server-to-client ping records on route `(2, 503)`.
It uses a synthetic replay with one client record and two server records to
verify directional filtering.

From the repository root, create the example directory.

```powershell
New-Item -ItemType Directory -Force .\LocalArtifacts\plugin-dev | Out-Null
```

Save this as `LocalArtifacts/plugin-dev/Entry.cs`.

```csharp
namespace AzurPacketPlugin
{
    public static class Entry
    {
        public static string Describe()
        {
            return PluginManifest.Describe(typeof(Entry).Assembly, "ping_counter", false);
        }

        public static void Run(bool live)
        {
        }
    }
}
```

Save this as `LocalArtifacts/plugin-dev/ping_counter.py`.

```python
class Plugin:
    packet_routes = {(2, 503)}

    def __init__(self, live, resources, emit, view):
        self._emit = emit
        self._received = 0
        self._complete = True

    def dispatch(self, event):
        kind = event["kind"]
        if kind == "packet":
            self._received += 1
        elif kind in {"untyped_packet", "packet_error", "capture_gap", "capture_error"}:
            self._complete = False

    def finish(self):
        self._emit({
            "kind": "ping_count",
            "received": self._received,
            "complete": self._complete,
        })
```

Compile the DLL and generate the capture from the repository root.

```powershell
$demo = (Resolve-Path .\LocalArtifacts\plugin-dev).Path
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$sdk = (Resolve-Path .\plugin_sdk\PluginManifest.cs).Path
& $compiler /nologo /target:library /platform:x64 /warnaserror+ `
    /reference:System.Web.Extensions.dll "/out:$demo\PingCounter.dll" `
    "/resource:$demo\ping_counter.py,ping_counter.py" "$demo\Entry.cs" $sdk
if ($LASTEXITCODE -ne 0) { throw 'PingCounter build failed.' }

@'
from pathlib import Path
from hook_source import Frame, RECORD, write_capture_frame

records = [(1, "2007"), (2, "1507000000"), (2, "1509000000")]
with Path("LocalArtifacts/plugin-dev/ping.capture").open("wb") as stream:
    for sequence, (direction, body) in enumerate(records, start=1):
        frame = Frame(RECORD, sequence, 0, direction, 503,
                      sequence * 1_000_000_000, bytes.fromhex(body))
        write_capture_frame(stream, frame)
'@ | python -B -
```

After building the parser, run the replay from a standard-user PowerShell session
at the repository root.

```powershell
.\dist\AzurPromilia_PacketParser.exe `
    --replay .\LocalArtifacts\plugin-dev\ping.capture `
    --plugin .\LocalArtifacts\plugin-dev\PingCounter.dll
```

Expected stdout is `{"kind": "ping_count", "received": 2, "complete": true}`.
To install the example, copy the DLL into the parser's `plugins/` folder
and use `--plugin PingCounter`. Reopen the desktop app to see the new DLL in
its list, or use **Add DLL…** and check its entry. Uncheck or close the plugin
before replacing its DLL.

## Native plugins

Use [packet_plugin.h](../packet_plugin.h) and [packet_route.h](../packet_route.h).
Build an x64 DLL with `AZUR_PACKET_PLUGIN_BUILD` defined to export the declared
C ABI functions. Return `AzurPacketPluginVersion` from
`AzurPacketPluginAbiVersion`. `Start` returns a non-null state pointer,
`OnEvent` and `Finish` return zero on success, and `Stop` releases state.

Export `AzurPacketPluginRoutes` with a DLL-owned array of up to 4,096 entries
for live capture. Omit it only for a replay-only plugin that consumes all
routes. Event data and `get_unsigned` are valid during `OnEvent`.
`get_unsigned` reads a top-level unsigned field and returns one when present.
Use the supplied `emit` callback for UTF-8 JSON objects. It remains valid
until `Stop` returns.

## Test before distributing

Replay known input both with and without the plugin to check packet selection
and output. Include a fixture with the same ID in both directions and a
fixture with missing or malformed input to exercise completion handling.
For plugins with a window, check that closing, unchecking, and reloading the
plugin leaves the parser able to process another replay. Ship the independently
built DLL to users of the matching parser package.
