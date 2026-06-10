# DesktopCapture.dll 逆向分析记录

分析时间：2026-06-10  
样本：`D:\chaoxing Exam\DesktopCapture.dll`  
IDA 工程：`D:\chaoxing Exam\DesktopCapture.dll.i64`

这份记录是我对 `DesktopCapture.dll` 做静态逆向后的整理。主要目的是弄清楚它到底采集什么、怎么采集、画面往哪里走，以及后续如果继续查宿主程序应该从哪里下手。

## 1. 样本基本信息

| 项 | 内容 |
|---|---|
| 文件名 | `DesktopCapture.dll` |
| 文件路径 | `D:\chaoxing Exam\DesktopCapture.dll` |
| 文件大小 | `73,728` bytes |
| 架构 | x86 / PE32 |
| ImageBase | `0x10000000` |
| MD5 | `6b8d4ce9e8aa0f9e9303b531a1a17113` |
| SHA256 | `b8af91b25056282cb5807eab901485fd82bf386095e7ad544436e17de4696c04` |
| 文件时间 | `2024-09-10 14:17:50` |
| PDB 路径 | `D:\RKChaoXing\MediaRecoder\x86\Release\DesktopCapture.pdb` |

PE 节表：

| Section | RVA | VirtualSize | RawSize | RawPtr |
|---|---:|---:|---:|---:|
| `.text` | `0x1000` | `0xC49B` | `0xC600` | `0x400` |
| `.rdata` | `0xE000` | `0x3C30` | `0x3E00` | `0xCA00` |
| `.data` | `0x12000` | `0x854` | `0x600` | `0x10800` |
| `.rsrc` | `0x13000` | `0x540` | `0x600` | `0x10E00` |
| `.reloc` | `0x14000` | `0xB94` | `0xC00` | `0x11400` |

## 2. 一句话结论

这是一个桌面画面采集 DLL。它本身负责枚举显示器、选择采集源、抓屏、封装帧数据，然后把帧通过回调交给宿主程序传进来的 `data_sink`。

我没有在这个 DLL 里看到网络上传、注册表持久化、注入、提权或者把截图直接落盘的逻辑。也就是说，这个 DLL 更像“采集模块”，不是完整的上传模块。真正把画面发到哪，应该在调用它的主程序里继续查。

## 3. 导出接口

IDA 里能看到几个核心导出，基本就是创建、销毁、版本信息：

| 地址 | 我在 IDA 里的命名 | 作用 |
|---|---|---|
| `0x10001100` | `DesktopCapture_CreateFromFILE` | 用 `FILE*` 作为日志参数创建采集对象 |
| `0x100011B0` | `DesktopCapture_CreateFromLogPath` | 用日志路径创建采集对象 |
| `0x10001260` | `DesktopCapture_Destroy` | 销毁采集对象 |
| `0x10001280` | `DesktopCapture_GetVersion` | 获取版本信息 |

原始导出名是 C++ 修饰名，例如：

```text
?CreateDesktopCapture@DesktopCapture@@SAPAV1@IV?$vector@IV?$allocator@I@std@@@std@@PAU_iobuf@@@Z
?CreateDesktopCapture@DesktopCapture@@SAPAV1@IV?$vector@IV?$allocator@I@std@@@std@@PAD@Z
?DestroyDesktopCapture@DesktopCapture@@SAXAAPAV1@@Z
?GetVersion@DesktopCapture@@SAXPADG@Z
```

## 4. 整体流程

我看到的主流程大概是这样：

```text
宿主程序
  -> 调用 CreateDesktopCapture
  -> 得到 DesktopCapture / DesktopCaptureImpl 对象
  -> 调用 Start(data_sink)
       保存 data_sink
       启动当前采集器
       创建后台采集线程

后台线程
  -> 循环调用当前 capturer 的 CaptureFrame
  -> 根据 FPS / capInterval sleep
  -> 直到停止标志被清掉

采集器
  -> GDI 或 Magnification 方式采集画面
  -> 封装成 MediaFrame
  -> 通过回调交给 sink
```

几个比较关键的函数：

| 地址 | 函数 | 说明 |
|---|---|---|
| `0x100090F0` | `RKCloud_DesktopCaptureImpl_ctor_FromFILE` | 构造实现对象 |
| `0x10009530` | `RKCloud_DesktopCaptureImpl_ctor_FromLogPath` | 另一种构造方式 |
| `0x10009800` | `RKCloud_DesktopCaptureImpl_SetParam` | 设置参数，里面会按 FPS 算采集间隔 |
| `0x10009A80` | `RKCloud_DesktopCaptureImpl_Start` | 保存 `data_sink`，启动采集线程 |
| `0x10009EA0` | `RKCloud_DesktopCaptureImpl_Stop` | 停止采集 |
| `0x1000A050` | `RKCloud_DesktopCaptureImpl_CaptureThread` | 后台采集线程 |
| `0x1000A370` | `RKCloud_DesktopCaptureImpl_SelectSource` | 选择采集源 |
| `0x1000A6F0` | `RKCloud_DesktopCaptureImpl_GetSourceList` | 获取显示器/采集源列表 |
| `0x1000AAD0` | `RKCloud_DesktopCaptureImpl_SwitchCapturerIfNeeded` | 根据情况切换 GDI / MAG 采集器 |

## 5. GDI 采集路径

GDI 路径比较直接，就是传统的桌面 DC + 内存 DC + bitmap。

关键函数：

| 地址 | 函数 | 说明 |
|---|---|---|
| `0x10001F90` | `RKCloud_ScreenGDICapturer_ctor` | GDI capturer 构造函数 |
| `0x10002460` | `RKCloud_ScreenGDICapturer_Start` | 启动 GDI 采集器 |
| `0x10002AB0` | `RKCloud_ScreenGDICapturer_SelectSource` | 选择显示器 |
| `0x10002F20` | `RKCloud_ScreenGDICapturer_CaptureFrame` | 准备 bitmap，然后调用实际抓屏函数 |
| `0x100026C0` | `RKCloud_ScreenGDICapturer_CaptureImage_BitBlt` | 真正的 GDI 抓屏逻辑 |
| `0x100033D0` | `RKCloud_ScreenGDICapturer_InitGDI` | 初始化 GDI 资源 |

`0x100026C0` 里能看到比较明确的抓屏证据：

- `BitBlt(..., SRCCOPY)`
- `GetDIBits`
- `GetCursorInfo`
- `CopyIcon`
- `GetIconInfo`
- `DrawIconEx`

所以 GDI 路径不仅抓屏幕，还会尝试把鼠标指针画到帧里面。

## 6. Magnification 采集路径

第二条路径是 Windows Magnification API。这里不是静态导入 `Magnification.dll`，而是运行时加载，然后用 `GetProcAddress` 解析函数。

关键函数：

| 地址 | 函数 | 说明 |
|---|---|---|
| `0x10003E70` | `RKCloud_ScreenMAGCapturer_dtor` | MAG capturer 析构 |
| `0x100043B0` | `RKCloud_ScreenMAGCapturer_Start` | 启动 MAG 采集器 |
| `0x10004620` | `RKCloud_ScreenMAGCapturer_SelectSource` | 选择显示器 |
| `0x10004A80` | `RKCloud_ScreenMAGCapturer_CaptureFrame` | MAG 主采集流程 |
| `0x10005090` | `RKCloud_ScreenMAGCapturer_SetExcludeWindowList` | 设置排除窗口列表 |
| `0x10005240` | `RKCloud_ScreenMAGCapturer_LoadMagnification` | 加载并解析 Magnification API |
| `0x10005660` | `RKCloud_ScreenMAGCapturer_InitMagnifierWindow` | 创建 Magnifier 窗口 |
| `0x10005FD0` | `RKCloud_ScreenMAGCapturer_Capture_MagSetWindowSource` | 调 `MagSetWindowSource` 触发采集 |
| `0x10006340` | `RKCloud_MAG_ImageScalingCallback` | MAG 回调，里面创建 `MediaFrame` |

`0x10005240` 解析的 API 包括：

```text
MagInitialize
MagUninitialize
MagSetWindowSource
MagSetWindowFilterList
MagSetImageScalingCallback
MagShowSystemCursor
```

这条路径还有一个比较重要的点：它支持排除窗口列表，也就是 `MagSetWindowFilterList` 那一类能力。

## 7. 采集到的画面传到哪

这是我重点看的地方。

结论：画面没有在这个 DLL 内直接上传。它会传给宿主程序传入的回调对象。

最终分发函数是：

| 地址 | 函数 |
|---|---|
| `0x1000ACA0` | `RKCloud_FrameCallback_FlipVerticalAndDispatch` |

这个函数里做了几件事：

1. 参数里有 `frame_desc` 和 `shared_frame_ctrl`
2. 如果标志位要求垂直翻转，就按 stride 交换 scanline
3. 最后调用 `this + 0x0C` 位置保存的 callback 对象
4. `this + 0x08` 是 source id
5. `frame_desc` 和 shared frame control block 会继续传给 callback

简化后的数据流：

```text
GDI:
BitBlt / GetDIBits
  -> RKCloud_MediaFrame_InitFromPixels
  -> capturer callback
  -> RKCloud_FrameCallback_FlipVerticalAndDispatch
  -> 宿主程序 data_sink

MAG:
MagSetImageScalingCallback
  -> RKCloud_MAG_ImageScalingCallback
  -> RKCloud_MediaFrame_InitFromPixels
  -> RKCloud_AsyncFrameQueue_PushSharedFrame
  -> CopyLatestFrameLocked
  -> RKCloud_FrameCallback_FlipVerticalAndDispatch
  -> 宿主程序 data_sink
```

所以如果要继续追“是否上传”，下一步不应该只盯这个 DLL，而是去宿主 EXE 里找：

- 谁调用了 `CreateDesktopCapture`
- 谁调用了 `Start(data_sink)`
- `data_sink` 的 vtable 指向哪里
- sink 收到 `MediaFrame` 后有没有编码、压缩、网络发送或写文件

## 8. 显示器枚举和 source list

显示器枚举相关函数：

| 地址 | 函数 | 说明 |
|---|---|---|
| `0x10007130` | `RKCloud_BuildMonitorSourceList_EnumDisplayMonitors` | 构建显示器列表 |
| `0x10006D20` | `RKCloud_MonitorEnumProc` | `EnumDisplayMonitors` 回调 |
| `0x10007350` | `RKCloud_AdjustMonitorRectFromHandle` | 用 `GetMonitorInfoW` 修正 RECT |
| `0x10007320` | `RKCloud_FreeMonitorSourceVector` | 释放 source vector |
| `0x10006AA0` | `RKCloud_WideStringToUtf8` | 显示器名称转 UTF-8 |

相关 API：

```text
EnumDisplayMonitors
GetMonitorInfoW
EnumDisplayDevicesW
SystemParametersInfoW
```

## 9. 关键字符串

这些字符串对定位样本比较有用：

```text
D:\RKChaoXing\MediaRecoder\x86\Release\DesktopCapture.pdb
RKCloud::ScreenGDICapturer::Start
RKCloud::ScreenGDICapturer::SelectSource
RKCloud::ScreenGDICapturer::CaptureFrame
RKCloud::ScreenMAGCapturer::Start
RKCloud::ScreenMAGCapturer::Load
RKCloud::ScreenMAGCapturer::Capture
RKCloud::DesktopCaptureImpl::Start
[DesktopCaptureImpl]: Current use cap type = %d(1:kScreenRtc;2:kScreenMag).
```

还有一些 MSVC STL 字符串，比如：

```text
vector<T> too long
string too long
deque<T> too long
```

这些更多是编译器/运行库痕迹，不是业务逻辑。

## 10. 地址和入口特征码

这些入口字节是从当前 DLL 文件里直接按 PE 节表取出来的。适合同版本定位，不适合作为跨版本强特征。

| 地址 | 函数 | 前 24 字节 |
|---|---|---|
| `0x10001100` | `DesktopCapture_CreateFromFILE` | `55 8B EC 6A FF 68 D7 CC 00 10 64 A1 00 00 00 00 50 83 EC 08 56 A1 08 20` |
| `0x100011B0` | `DesktopCapture_CreateFromLogPath` | `55 8B EC 6A FF 68 D7 CC 00 10 64 A1 00 00 00 00 50 83 EC 08 56 A1 08 20` |
| `0x100026C0` | `RKCloud_ScreenGDICapturer_CaptureImage_BitBlt` | `55 8B EC 6A FF 68 E2 CD 00 10 64 A1 00 00 00 00 50 B8 E4 18 00 00 E8 05` |
| `0x10002F20` | `RKCloud_ScreenGDICapturer_CaptureFrame` | `55 8B EC 6A FF 68 1B CE 00 10 64 A1 00 00 00 00 50 B8 A8 19 00 00 E8 A5` |
| `0x10004A80` | `RKCloud_ScreenMAGCapturer_CaptureFrame` | `55 8B EC 6A FF 68 46 CF 00 10 64 A1 00 00 00 00 50 B8 78 1A 00 00 E8 45` |
| `0x10005240` | `RKCloud_ScreenMAGCapturer_LoadMagnification` | `55 8B EC B8 98 19 00 00 E8 93 76 00 00 A1 08 20 01 10 33 C5 89 45 FC 56` |
| `0x10006340` | `RKCloud_MAG_ImageScalingCallback` | `55 8B EC 6A FF 68 B7 CF 00 10 64 A1 00 00 00 00 50 83 EC 0C 53 56 57 A1` |
| `0x1000A050` | `RKCloud_DesktopCaptureImpl_CaptureThread` | `55 8B EC 83 E4 F0 B8 58 31 00 00 E8 80 28 00 00 A1 08 20 01 10 33 C4 89` |
| `0x1000ACA0` | `RKCloud_FrameCallback_FlipVerticalAndDispatch` | `55 8B EC 6A FF 68 A0 D3 00 10 64 A1 00 00 00 00 50 83 EC 1C 53 56 57 A1` |

## 11. API 特征

如果从行为/API 角度识别它，我会重点看下面这些组合。

GDI 抓屏：

```text
BitBlt
GetDIBits
CreateCompatibleBitmap
CreateCompatibleDC
DrawIconEx
GetCursorInfo
```

Magnification 抓屏：

```text
Magnification.dll
MagInitialize
MagSetWindowSource
MagSetWindowFilterList
MagSetImageScalingCallback
MagShowSystemCursor
```

显示器枚举：

```text
EnumDisplayMonitors
GetMonitorInfoW
EnumDisplayDevicesW
```

## 12. YARA 规则草稿

这个规则主要用于识别这个组件或同系列构建。实际投产前还要拿样本库测一下误报。

```yara
rule Win32_DesktopCapture_RKCloud_Component
{
    meta:
        description = "Detects RKCloud/ChaoXing DesktopCapture.dll screen capture component"
        sha256 = "b8af91b25056282cb5807eab901485fd82bf386095e7ad544436e17de4696c04"
        author = "reverse notes"
        date = "2026-06-10"

    strings:
        $pdb = "D:\\RKChaoXing\\MediaRecoder\\x86\\Release\\DesktopCapture.pdb" ascii
        $gdi1 = "RKCloud::ScreenGDICapturer::CaptureFrame" ascii
        $gdi2 = "RKCloud::ScreenGDICapturer::SelectSource" ascii
        $mag1 = "RKCloud::ScreenMAGCapturer::Capture" ascii
        $mag2 = "RKCloud::ScreenMAGCapturer::Load" ascii
        $impl = "RKCloud::DesktopCaptureImpl::Start" ascii
        $captype = "[DesktopCaptureImpl]: Current use cap type = %d(1:kScreenRtc;2:kScreenMag)." ascii
        $fmt = "%s , %s line %d: %s\\n" ascii

    condition:
        uint16(0) == 0x5A4D and
        3 of ($pdb, $gdi*, $mag*, $impl, $captype, $fmt)
}
```

## 13. 我对这个 DLL 的判断

这个 DLL 的定位比较明确：它就是一个桌面采集模块。它实现了 GDI 和 Magnification 两套采集方式，支持显示器枚举、选择采集源、采集鼠标指针、排除窗口列表和后台线程定时采集。

从目前这个 DLL 本身看，没看到直接外传。帧数据最终通过虚函数回调交给宿主程序，所以真正敏感的部分应该在宿主程序的 sink 里。

后续如果继续分析，我会优先从这几个地方下断点：

| 断点 | 用途 |
|---|---|
| `0x100026C0` | GDI 实际抓屏点 |
| `0x10006340` | MAG 回调拿到画面的地方 |
| `0x100039B0` | MAG 帧进入异步队列 |
| `0x1000ACA0` | 最终回调给宿主 sink |
| `BitBlt` | GDI 抓屏 API |
| `GetDIBits` | 像素提取 API |
| `MagSetWindowSource` | MAG 触发采集 |
| `MagSetImageScalingCallback` | MAG 设置帧回调 |

如果要继续确认“画面最终发到哪”，下一步应该分析宿主 EXE，而不是继续只看这个 DLL。

