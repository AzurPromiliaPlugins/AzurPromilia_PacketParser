# Licensing and provenance

The project-owned parser, plugin SDK, build scripts, icons and original documentation are available under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). The same terms cover the SDK source and examples included in the corresponding source archive. Each Windows release is paired with the source used to build it. [Project license](LICENSE)

## Components in the Windows distribution

| Component | Origin and terms |
| --- | --- |
| CPython 3.14.10 | Selected components of the official x64 embeddable distribution, including its standard library, libffi and the Microsoft Visual C++ runtime files. The original combined notices are in `_runtime/Python-LICENSE.txt`. [Upstream release and source](https://www.python.org/downloads/release/python-31410/) |
| Protobuf 7.36.2 | The Python modules and upb extension come from Google's Windows x64 wheel. Its BSD license is in `_runtime/Protobuf-LICENSE.txt`. [Upstream release and source distribution](https://pypi.org/project/protobuf/7.36.2/#files) |

The binary build downloads the two runtime archives identified in `runtime-lock.json`, verifies their SHA-256 hashes, and reuses verified local copies.

## References used in development

- Earlier development downloaded Zetsa's `Translator.zig` as a local research reference and six beta schema files for comparison and optional tracker tests. Some beta field declarations match the mainland schemas. The retained mainland type export reproduces the shipped schema files and compiled descriptor. [Zetsa reference revision](https://github.com/zetsa-ps/zetsa/tree/e119f8c532b02c8ce4741dbb168460df29b06610)

The original workspace's source review compared 603 files from eight upstream projects. Whole-file comparisons and runs of eight consecutive nontrivial lines found matches among generated Protobuf declarations. This comparison can miss short or substantially rewritten passages.

A separate byte comparison found the same 127-byte table in Zetsa's translator, the development workspace's native provider source, and its installed DLL. A recorded extraction from the mainland client has the same SHA-256 digest. The available history does not identify which copy supplied the native initializer. The public source archive includes the provider and its table, and the Windows archive includes the compiled provider; the downloaded reference implementation is not distributed.

The project uses the game name for identification. The mainland publisher's fair-play notice addresses third-party tools during play and possible account penalties. Users are responsible for checking the rules that apply to a live session. [Publisher's notice](https://www.taptap.cn/moment/874001843280152587?group_id=742423)
