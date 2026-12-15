# 《蓝色星原：旅谣》Windows x64 插件平台

**简体中文** · [English (US)](README.en-US.md)

平台将实时采集或回放中的封包解码后提供给插件。需要提权的采集操作由平台主进程负责，插件代码以 Windows 标准用户权限运行。

平台支持国服客户端。对**台港澳服、日服和韩服**的支持仍处于**实验阶段**，这些客户端的部分封包可能无法采集或解析有误。

实时采集需要管理员权限。采集进程以管理员权限运行，插件则以 Windows 标准用户权限运行。解析器可以放在任意目录；加载第三方 DLL 时，请把它放在插件无法写入的位置，以免插件替换解析器后在下次提权时获得管理员权限。插件 DLL 仍可放在你的用户目录中。

用 `SHA256SUMS` 校验 Windows ZIP，然后完整解压。将两个 EXE、`_runtime`、`AzurCapture.dll` 和 `AzurCaptureInjector.exe` 放在一起。任意目录均可，包括用户目录。支持 Windows 10 或 11 x64，需要 .NET Framework 4.8 和 Visual C++ v14 x64 运行库。[Microsoft 运行库下载](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170)

打开 `AzurPromilia_PacketParser.exe`。**打开回放…** 可以读取已保存的采集文件，无需提权。点击 **开始** 进行实时采集时，Windows 会请求管理员权限。确认授权后，提权后的解析器会在同一目录中按所选插件开始采集。取消授权会保留原窗口，仍可打开回放。

请从各插件的 GitHub 仓库下载。 [雷达](https://github.com/AzurPromiliaPlugins/AzurPromilia_Radar_Plugin) · [伤害统计](https://github.com/AzurPromiliaPlugins/AzurPromilia_Damage_Plugin)

**先开始实时采集，再启动游戏。** 如果游戏已在运行，请先退出游戏。将 **游戏 PID** 留空，点击 **开始**，然后按需确认 Windows 提权提示。看到解析器显示 **正在等待《蓝色星原：旅谣》…** 后，再启动《蓝色星原：旅谣》。

实时采集时，点击 **开始** 会启动本压缩包内含的采集组件。组件会将 DLL 注入游戏进程，在客户端内部读取明文消息体。直接从网络抓包只能得到这些消息的密文。DLL 通过本机命名管道将消息体的副本传给解析器。

> [!WARNING]
> **使用实时采集，风险自负。** 国服发行方禁止在游戏过程中使用第三方工具，违规可能导致账号被冻结或封停。将 DLL 加载到游戏进程也可能影响游戏稳定性。使用 **打开回放…** 可离线读取已保存的采集文件。[发行方公平运营声明](https://www.taptap.cn/moment/874001843280152587?group_id=742423)

在安装目录中打开普通用户的 PowerShell，即可运行以下回放命令。

```powershell
.\AzurPromilia_PacketParser.exe --help
.\AzurPromilia_PacketParser.exe --replay .\session.capture
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Damage_Plugin
.\AzurPromilia_PacketParser.exe --replay .\session.capture --plugin AzurPromilia_Radar_Plugin
```

使用 **添加 DLL…** 选择可信的外部插件。如果 Windows 添加了下载标记，平台会在添加前询问是否解除锁定。对列表中已有的插件，可以选中后点击 **解除 DLL 锁定…**。勾选插件即可启用。插件模型、窗口和原生插件 DLL 均以标准用户权限运行，并可访问该用户的文件。解析器排除账号专用封包并移除游戏封包中的已知账号字段。日志仍含玩家信息，请选择私有目录保存。点击 **清除** 可关闭日志记录。

对应的 `-source.zip` 提供源码、SDK 文档和构建脚本。用同一版本的 `SHA256SUMS` 核对下载的压缩包。压缩包根目录包含 `LICENSE` 和 `THIRD_PARTY.md`。
