# 《蓝色星原：旅谣》插件平台

**简体中文** · [English (US)](README.en-US.md)

[![总下载量](https://img.shields.io/github/downloads/AzurPromiliaPlugins/AzurPromilia_PacketParser/total.svg)](https://github.com/AzurPromiliaPlugins/AzurPromilia_PacketParser/releases)

《蓝色星原：旅谣》Windows x64 插件平台从实时采集或已保存的回放中读取网络封包，并将解码后的数据提供给插件。插件通过统一的 SDK 声明需要接收的消息。

| 发布仓库 | Windows 文件 |
| --- | --- |
| [插件平台](docs/packet-parser.md) | `AzurPromilia_PacketParser.exe` |
| [伤害统计](https://github.com/AzurPromiliaPlugins/AzurPromilia_Damage_Plugin) | `AzurPromilia_Damage_Plugin.dll` |
| [雷达](https://github.com/AzurPromiliaPlugins/AzurPromilia_Radar_Plugin) | `AzurPromilia_Radar_Plugin.dll` |

## 客户端支持情况

平台支持国服客户端。对**台港澳服、日服和韩服**的支持仍处于**实验阶段**，这些客户端的部分封包可能无法采集或解析有误。

## 插件权限管理

实时采集需要管理员权限。采集进程以管理员权限运行，而插件在独立进程中以 Windows 标准用户权限运行。解析器现在可以放在任意目录，因此加载第三方 DLL 时请把它放在插件无法写入的位置：能替换解析器的插件会在你下次确认 Windows 提权提示时获得管理员权限。只需该目录仅你的 Windows 账户可写即可，插件 DLL 仍可放在用户目录中。

开发这个平台的目的是将实时采集所需的权限与插件获得的权限分开。平台的主进程负责启动原生采集组件等需要提权的操作。插件模型、原生 DLL 和窗口在独立进程中以 Windows 标准用户权限运行，并接收解码后的封包事件。如果平台无法以该权限启动工作进程，就会拒绝加载插件。插件可以访问当前用户有权使用的文件和网络，请仅启用可信的 DLL。[权限管理技术说明（英文）](docs/packet-parser.md#plugin-privileges)

## 为什么实时采集需要注入游戏进程

游戏会加密本解析器需要的网络通信。直接从网络抓包只能得到这些消息的密文，解析器无法将其直接当作 Protobuf 消息读取。实时采集组件会将 DLL 注入游戏进程，在客户端解密后读取收到的消息体，并在客户端加密前读取发出的消息体。DLL 通过本机命名管道将消息体的副本传给解析器。解析器及其插件均在游戏进程之外运行。

> [!WARNING]
> **使用实时采集，风险自负。** 国服发行方禁止在游戏过程中使用第三方工具，违规可能导致账号被冻结或封停。将 DLL 加载到游戏进程也可能影响游戏稳定性，尤其是在游戏更新后。如需离线分析，可使用 **打开回放…** 直接读取已有的 `.capture` 文件。[发行方公平运营声明](https://www.taptap.cn/moment/874001843280152587?group_id=742423)

## 在 Windows 上安装

1. 下载同一版本的 Windows x64 ZIP 和 `SHA256SUMS`。在 PowerShell 中运行 `Get-FileHash .\<下载的文件名>.zip -Algorithm SHA256`，将结果与校验文件中对应的值比较。
2. 完整解压 ZIP，将两个 EXE、`_runtime`、`AzurCapture.dll` 和 `AzurCaptureInjector.exe` 放在一起。任意目录均可，包括用户目录；点击 **开始** 进行实时采集时，Windows 会请求管理员权限。
3. 需要 Windows 10 或 11 x64、.NET Framework 4.8 和 Microsoft Visual C++ v14 x64 运行库。发行包自带 Python 运行时和原生采集组件，无需另行安装发布组件。[Microsoft 运行库下载](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170)
4. 从插件自己的发布仓库下载 ZIP，使用该插件的 `SHA256SUMS` 校验后解压。打开插件平台，使用 **添加 DLL…** 选择 DLL。如果 Windows 添加了下载标记，平台会询问是否解除锁定。仅在信任来源时确认，然后勾选该插件以启用它。

如果插件已经添加，或已复制到 `plugins` 目录，请选中对应条目并点击 **解除 DLL 锁定…**。此操作会移除该 DLL 的下载标记。使用命令行时，可先在可信 DLL 的 Windows 文件属性中解除锁定。

## 使用

勾选所需插件。**打开回放…** 可以读取已保存的 `.capture` 文件，无需提权。点击 **开始** 进行实时采集时，Windows 会请求管理员权限。确认后，提权后的解析器会在同一目录中沿用当前选择并启动发布器。取消授权会保留原窗口，采集不会开始。若解析器已有管理员权限，则直接开始采集。点击 **停止** 结束本次采集。

**先开始实时采集，再启动游戏。** 如果游戏已在运行，请先退出游戏。将 **游戏 PID** 留空，点击 **开始**，然后按需确认 Windows 提权提示。看到解析器显示 **正在等待《蓝色星原：旅谣》…** 后，再启动《蓝色星原：旅谣》。

在安装目录中打开普通用户的 PowerShell，即可运行以下回放命令。交互式实时采集命令会请求提权，并在新的管理员控制台中运行。如果脚本需要重定向输入或输出，请从管理员终端启动解析器，以保留这些数据流。

```powershell
.\AzurPromilia_PacketParser.exe --help
.\AzurPromilia_PacketParser.exe --replay .\session.capture
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Damage_Plugin
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Radar_Plugin
```

可重复指定 `--plugin` 来同时启用多个插件。伤害统计默认在控制台输出摘要，添加 `--plugin-windows` 可打开它的悬浮窗。雷达默认打开窗口。回放结束后，插件窗口会保留，直到手动关闭。

封包日志可按需开启。将 **封包日志文件夹** 设为私有且可写的目录。登录、会话密钥和账号专用封包会被排除。游戏封包仍含玩家信息，请妥善保管日志和旧录像。在本地开发工作区可使用 `LocalArtifacts/diagnostics/packets/`。[封包诊断文档（英文）](docs/packet-parser.md#packet-diagnostics)

## 构建

需要 Windows x64、PowerShell、Python 3.10 或更高版本，以及 x64 .NET Framework 4.x 编译器。运行时构建脚本下载 `runtime-lock.json` 中指定的官方 CPython 压缩包和 Protobuf wheel，并校验 SHA-256。离线构建时，将 `AZUR_RELEASE_CACHE` 指向存有这些指定版本文件的目录。构建实时采集组件还需要 Visual Studio 的 x64 C++ 工具。

```powershell
.\build_analyzer.ps1
.\hook\build.ps1 -Test
python -B .\release\package.py
```

第一条命令将解析器构建到 `dist/`。第二条命令构建 `hook/` 中的采集组件和注入辅助程序，将 `AzurCapture.dll` 和 `AzurCaptureInjector.exe` 输出到 `dist/`，并运行原生离线检查；省略 `-Test` 可只构建，使用 `-DistributionDirectory` 可将产物安装到其他目录的解析器旁。第三条命令按发布清单生成 Windows ZIP、对应的源码 ZIP 和校验文件，输出到 `dist/releases/<version>/`；Windows ZIP 包含编译好的采集组件，源码 ZIP 包含其构建脚本和源码。可从 Git 工作区或同版本的源码 ZIP 构建。插件分别在各自的仓库中构建和打包。组件说明见 [hook/README.md](hook/README.md)。

构建产物包含 `protocol/` 中已编译的描述符和按收发方向区分的消息映射。插件开发者可用映射查找消息 ID 和对应的负载类型，再查阅同目录下的共享协议定义。[消息映射](protocol/message-id-map.csv) · [协议入口](protocol/azur_promilia.proto)

## 测试

使用运行测试的同一个 Python 解释器安装指定版本的依赖。

```powershell
python -m pip install -r .\requirements.txt
python -B -m unittest discover -s .\tests
```

在 Visual Studio x64 开发人员命令行中运行 `python -B release/verify_download.py <Windows ZIP 路径> --with-boundary`，可验证资源管理器解压、随包提供的采集组件、下载 DLL 的处理、标准用户实时采集被阻止，以及回放时插件的加载与停止。加上 `--require-elevated` 还可以验证已提权的解析器能否启动发布器并接收两个模拟封包；请在启用了 UAC 的交互式 Windows 桌面上以管理员身份打开开发人员命令行运行。

## 开发插件

插件 SDK 文档介绍托管和原生插件接口、封包订阅、生命周期，以及一个可构建的模拟回放示例。[插件 SDK 文档（英文）](plugin_sdk/README.md)

## 许可证与源码

项目自有代码和 SDK 仅采用 GNU AGPL 第 3 版（`AGPL-3.0-only`）。[许可证](LICENSE)
