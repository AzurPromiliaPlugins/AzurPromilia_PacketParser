# AzurCapture producer

`AzurCapture.dll` is the in-process packet producer for the mainland, Taiwan,
Japan and Korea PC builds of Azur Promilia. It hooks the game's **already-decoded**
packet entry points and serves decoded Protobuf bodies to
`AzurPromilia_PacketParser.exe`. No session traffic key is copied and no socket
traffic is decrypted by the DLL.

The parser never loads this DLL, and neither does the game. `AzurCaptureInjector.exe`
waits for a new `AzurPromilia.exe` or `AzurPromiliaJP.exe`, captures the process
handle immediately, and maps the provider image with its own PE loader, the same
division of work as Cabbird's launcher. The target gets no Windows loader module:
the mapper applies relocations, a remote bootstrap resolves imports and registers
the exception table, and only then does the image entry point and
`AzurPromiliaHookStart` run.
The injector reports `pid=<game pid>` only after both decode hooks are installed
and the publisher pipe is listening; a rejected build returns
`status=<Win32 code>` instead. The parser opens the publisher pipe itself. The
parser must be started before the game; run it elevated when the launcher runs the
game elevated.

## Manual mapping

`src/manual_map.cpp` reads the DLL, builds the image in this process, applies
base relocations, and writes it to a private allocation in the target. It walks
the target's PEB loader list to find `kernel32.dll` and `ntdll.dll`, then
resolves `LoadLibraryA`, `GetProcAddress` and `RtlAddFunctionTable` from those
remote modules. `src/map_stub.asm` is copied into the target and run as a
thread: it loads every import dependency inside the target, patches the IAT,
registers the image's `.pdata`, calls the image entry point (CRT initialization
and `DllMain`), and calls the `AzurPromiliaHookStart` export. Section protections
are restored after that thread exits.

The image must be a TLS-free x64 DLL; a static TLS directory is rejected with
`ERROR_NOT_SUPPORTED`. The provider is compiled with `/Zc:threadSafeInit-` for
that reason, so its function-local statics rely on single-owner initialization.
A just-created process briefly reports an empty loader list and can hand out a
handle that is denied memory access for its lifetime; the helper waits for the
loader list and reopens denied handles for a short window before failing.

## Hooks

The installed `GameAssembly.dll` is matched by its full SHA-256 against the
regional profiles in `src/targets.h`. Each profile pins the translator RVAs and
entry prologues for that build:

| Profile | Executable | Build | `UnPackPacket` RVA | `SerializeMessage` RVA | `GetBuffer` RVA | `Length` RVA |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| mainland | `AzurPromilia.exe` | 1.0.0.30 | `0x0501A1C0` | `0x05018E30` | `0x05943840` | `0x05944380` |
| taiwan | `AzurPromilia.exe` | 1.0.0.2646520 | `0x050B9EF0` | `0x050B8BB0` | `0x0593E1B0` | `0x0593ECF0` |
| japan | `AzurPromiliaJP.exe` | 1.0.2 | `0x050CB910` | `0x050CA5D0` | `0x0594FC60` | `0x059507A0` |
| korea | `AzurPromilia.exe` | 1.0 | `0x0567AA70` | `0x05679660` | `0x060591E0` | `0x06058D60` |

The detour replaces whole instructions covering at least five bytes. This is five
bytes for the mainland, Taiwan and Japan translators; the Korean
`SerializeMessage` entry starts with three pushes and needs six bytes. A
trampoline is allocated within ±2 GiB, and `src/hook_stubs.asm` uses `PROC FRAME`
stubs so game exceptions unwind correctly. The record bytes are read from the
translator's `StreamBuffer` through the game's own `GetBuffer()`/`Length`
helpers. All four profiles use the same stream offsets (`0x60` send, `0x68`
receive), header size (25), XOR table and IL2CPP array layout.

Installation is all-or-nothing: if the second detour fails, the first is
restored. The full module hash is checked before any hook is installed. If the
prologue or hash does not match, the DLL stays inert.

The target values are derived from the regional `GameAssembly.dll` and
`global-metadata.dat`. `Diagnostics/RegionalInventory/provider_inputs.py`
downloads only the minimal provider files from the regional manifests, and
`provider_profile.py` decrypts the metadata, runs Il2CppDumper and emits the
profile values. See `Diagnostics/RegionalInventory/README.md` for the sources and
update procedure.

## Decoding

Inbound records are final at `UnPackPacket`; the body starts at offset 25 and the
compression bit is historical.

Outbound records are observed after `SerializeMessage`:

- `0x04/0x05` AES-GCM: plaintext; `Pack` seals later. Bit `0x01` expands as raw LZ4.
- `0x00/0x01` startup XOR: the serializer already applied the fixed public XOR
  table; the DLL reverses it and expands bit `0x01`. This is not a session key.
- `0x02/0x03` legacy RC4: transformed inside the serializer, so skipped and
  counted. Retained live captures contain none.

## Publisher and parser API

The duplex pipe `\\.\pipe\azur-capture-v2-<game pid>` accepts up to eight local
connections under the publisher's Windows account. Each connection starts with
an empty subscription. The parser sends its loaded plugins' directional routes.
The publisher queues matching records for that connection and gives them its
own sequence numbers.

Each reader retains up to 256 records or 16 MiB of frames. Matching readers
share packet payload storage. A reader that falls behind resumes at its oldest
retained record and sees a sequence gap on its own connection. Upstream input
loss is reported to readers with active packet subscriptions.

`AzurCaptureInjector.exe` runs with `--dll PATH` and `--timeout-ms N`, prints
`pid=<game pid>` on success or `status=<Win32 code>` on failure, and treats stdin
EOF as a cancel request. The parser waits for that line and then reads the pipe
directly, so no native capture code is loaded into the parser process.

The mapped image exports this API (`hook_api.h`):

| Export | Result |
| --- | --- |
| `AzurPromiliaHookVersion()` | Provider ABI version |
| `AzurPromiliaHookStart(const wchar_t*)` | Starts the producer; the path selects the diagnostic log directory |
| `AzurPromiliaHookStatusQuery(AzurHookStatus*)` | Producer counters |
| `AzurPromiliaHookStop()` | Restores both decode patches and stops the producer |

The parser subscribes and reads frames through the pipe. Independent processes
can open pipe handles directly up to the publisher's eight-reader limit. A
direct reader should open the pipe
for read and write access and verify `GetNamedPipeServerProcessId` against the
requested game PID before consuming data. Open the client in byte-read mode and
read exactly the requested number of bytes for each frame header and body. Send
each complete subscription as one pipe message. The request contains the four
ASCII bytes `ABS1`, a little-endian 32-bit count (up to 4096), and that many
pairs of 32-bit direction and message ID values. An empty request clears the
subscription. A request containing only the pair `(0, 0)` selects all decoded
packets for that reader. The publisher acknowledges a valid request with a
header-only frame of kind 4; readers skip it. Saved captures retain the version 1
record, heartbeat and loss format.

| Version 1 header field | Size | Value |
|---|---:|---|
| Frame size | 4 | Header plus body length in bytes |
| Version | 2 | `1` |
| Kind | 1 | `1` record, `2` heartbeat, `3` upstream input loss, `4` subscription acknowledgment (live only) |
| Direction | 1 | `1` client to server or `2` server to client for records |
| Sequence | 8 | Record number on this connection, starting at 1 |
| Timestamp | 8 | Nanoseconds since the Unix epoch for records |
| Message ID | 4 | Numeric protocol ID for records |
| Reserved | 4 | `0` |

All multi-byte fields are little-endian. Only record frames can carry a body.
Heartbeats carry the latest sequence for that reader, with the other record
fields set to zero. An input-loss notice sets all record fields to zero. On
the parser feed, sequence jumps become `capture_gap` and upstream loss notices
become `capture_error`.

## Building

```powershell
.\build.ps1 -Test
```

The default output is `..\dist\AzurCapture.dll` and its helper
`..\dist\AzurCaptureInjector.exe`. Install both beside the parser. Use
`-DistributionDirectory` to build beside a parser installed in a different
folder. Test binaries go to `build`. The provider uses the dynamic MSVC runtime.

## Verification

`build.ps1 -Test` builds and runs:

1. Decoded-record checks (inbound unchanged, outbound GCM/XOR/LZ4, account packet exclusion
   including `5001`/`5014`, invalid and skipped records).
2. The inline detour and `PROC FRAME` trampoline stub on local assembly targets,
   including a six-byte prologue.
3. The injector helper reporting a discovery timeout.
4. Concurrent raw pipe clients against a local publisher, including late joins,
   a stalled client, and upstream loss notices.
5. A self-map check that runs the production mapper against the test process,
   then calls `AzurPromiliaHookStart` and `AzurPromiliaHookStatusQuery` in the
   mapped image.

`AzurPromilia_PacketParser/tests/test_analyzer.py` covers the parser's live frame
path: the subscription request, acknowledgment skipping, heartbeats, records and
loss notices.

## Limitations

- Legacy RC4 is skipped because it is transformed before the observer can read
  it and no key is copied.
- The policy is loaded once at startup; reinject to change it.
- The mapper needs one executable private allocation for its bootstrap and one
  for the image. A target with Arbitrary Code Guard would reject both, and the
  provider must stay TLS-free for the image to be accepted.
- Injecting game code can violate the game's terms and may be blocked by its
  anti-cheat. Use at your own risk.
- Only the four PC builds listed in `src/targets.h` are targeted. Other builds
  stay inert.
