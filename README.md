# Chaoxing Exam 屏幕捕获链路逆向分析报告

## 1. 分析对象

本次分析的程序目录为：

```text
D:\chaoxing Exam
```

主要关注和屏幕画面采集、编码、封装、输出相关的组件。实际分析下来，和这条链路关系最密切的是下面几个文件：

| 文件 | SHA256 | 角色 |
| --- | --- | --- |
| `DesktopCapture.dll` | `b8af91b25056282cb5807eab901485fd82bf386095e7ad544436e17de4696c04` | 屏幕采集 |
| `MediaMixer.dll` | `dd9c9eac4511d341c74ee5baa3d82984e7a4f951f7d88caa7f2bff3b985b23fc` | 采集对象创建、音视频输入管理 |
| `MCUControl.dll` | `84efdbff979446a22eac76ce21cf52d9e5a8de621bbf9363ab44f456af1de8f6` | 媒体引擎控制，负责输入、混流、输出、封装调度 |
| `MediaEncoder.dll` | `f21c7fae37d751601cbd06d1ea95d1111d519ed7fc377a10b7c94b92ebb04a2a` | 编码 |
| `VideoMixer.dll` | `4e2d204c33b4433610d1d8856cbf1cece2ff93abc24b82a8a13b7a940bde8d54` | 视频混流 |
| `MediaPackage.dll` | `641e5db7703115df0f6dfa6b2d369aa6929e934857784b92428f503bb5dbaf70` | 封装和最终输出 |

主程序 `CXexam.exe` 和目录里的 `CXexam副本.exe` 哈希一致：

```text
8131252bd0f848175154cf18495003bcd1b342a2c01c7db7e8602f802166e364
```

## 2. 总体结论

这套程序不是简单地“定时保存一张截图再上传”，而是一条完整的屏幕媒体流链路。

从逆向结果看，屏幕画面先由 `DesktopCapture.dll` 抓取成帧，然后进入 `MediaMixer.dll`，再转入 `MCUControl.dll` 的媒体引擎。后面会经过混流、编码、封装，最后由 `MediaPackage.dll` 写到一个运行时传入的 `outpath`。

我现在能确认的链路如下：

```text
DesktopCapture.dll
    |
    v
MediaMixer.dll
    |
    v
MCUControl.dll
    |
    v
VideoMixer.dll / MediaEncoder.dll
    |
    v
MediaPackage.dll
    |
    v
outpath: 文件路径或 FFmpeg 支持的 URL
```

这里的 `outpath` 比较关键。它不是在 DLL 字符串里硬编码的固定地址，而是运行时传进 `MediaPackageImpl_Init` 的参数。也就是说，静态文件里看不到最终后台地址，不代表没有上传，只能说明上传地址不是直接写死在这些 DLL 里。

## 3. 屏幕采集方式

`DesktopCapture.dll` 是这条链路里真正负责屏幕采集的模块。

它导入了这些典型 GDI 抓屏 API：

```text
USER32.dll!GetDC
GDI32.dll!CreateCompatibleBitmap
GDI32.dll!BitBlt
```

相关字符串也很直接：

```text
RKCloud::ScreenGDICapturer::Capture
RKCloud::ScreenGDICapturer::SelectSource
[DesktopCapture::GDI]: BitBlt failed ...
[DesktopCapture::GDI]: CaptureImage m_hdcMemDC m_hdcScreen m_hDesktopWnd is NULL.
```

所以这部分基本可以确定是 GDI 截屏路线，不是浏览器截图，也不是摄像头画面，更不是单纯检测窗口标题。

### 3.1 抓的是哪块屏幕

从 `MediaMixer.dll` 反推调用逻辑看，它会先让 `DesktopCapture.dll` 枚举屏幕源，然后根据传入参数里的 `screen_index` 选择其中一个源。

关键函数：

```text
MediaMixerImpl_CreateDesktopCapture @ 0x10004AB0
```

这里用到的参数偏移：

```text
param + 24 = screen_index
```

DesktopCapture 里的日志也有类似内容：

```text
SelectSource srcId(%d), monitor(%s)-{...}
SelectSource srcId(%d), src monitor(%s)-{...} Real Width=%d Height=%d
```

所以它不是无差别抓所有显示器，而是选择某个显示器/屏幕源。实际抓主屏还是副屏，取决于上层传入的 `screen_index`。

## 4. 采集频率

采集频率不是写死在 `MediaMixer.dll` 里的，而是由参数控制。

`MediaMixerImpl_SetParam` 读取 `param+12` 作为 FPS，并限制范围：

```text
MediaMixerImpl_SetParam @ 0x10002E10

param + 12 = fps
fps 被限制在 1..25
```

前面对 `DesktopCapture.dll` 的分析里也能看到，最终会换算成微秒间隔：

```text
capInterval_us = 1000000 / fps
```

换算一下：

| FPS | 采集间隔 |
| --- | --- |
| 1 | 约 1 秒一帧 |
| 5 | 约 200 ms 一帧 |
| 15 | 约 66.7 ms 一帧 |
| 25 | 约 40 ms 一帧 |

所以屏幕采集源头是周期性帧采集。它不是毫无间隔地持续复制像素，但后续会把这些帧当成视频帧处理。FPS 高的时候，后台看到的效果就接近普通屏幕录像。

## 5. MediaMixer.dll 分析

`MediaMixer.dll` 是屏幕采集对象和媒体引擎之间的中间层。它自己不负责网络，也不直接编码。

关键导入：

```text
DesktopCapture.dll!CreateDesktopCapture
DesktopCapture.dll!DestroyDesktopCapture
DesktopCapture.dll!GetVersion
LoopbackCapture.dll!CreateLoopbackCapture
LoopbackCapture.dll!DestroyLoopbackCapture
MCUControl.dll!CreateMCUControlObj
MCUControl.dll!DestroyMCUControlObj
```

### 5.1 关键函数

| 地址 | 名称 | 说明 |
| --- | --- | --- |
| `0x10002E10` | `MediaMixerImpl_SetParam` | 主配置函数 |
| `0x10004AB0` | `MediaMixerImpl_CreateDesktopCapture` | 创建屏幕采集对象 |
| `0x10004060` | `MediaMixerImpl_OnVideoFrame` | 屏幕帧回调 |
| `0x10003E80` | `MediaMixerImpl_ForwardFrameToMcu` | 把帧转给 MCUControl |
| `0x10005280` | `MediaMixerImpl_CreateLoopbackCapture` | 创建音频采集对象 |

### 5.2 SetParam 参数

`MediaMixerImpl_SetParam` 里可以确认这些参数：

| 偏移 | 含义 |
| --- | --- |
| `+0` | 视频码率，限制到 `800000..4000000` |
| `+4` | 宽度 |
| `+8` | 高度 |
| `+12` | FPS，限制到 `1..25` |
| `+16` | 质量/GOP 类参数，最大限制到 `16` |
| `+20` | 是否创建采集对象 |
| `+24` | 屏幕源索引 |
| `+28` | 传给 DesktopCapture 的参数 |

这一步还会配置音频参数。默认音频参数为：

```text
channels      = 2
sample_rate   = 44100
bitrate       = 128000
frame_samples = 1024
bits/sample   = 16
```

### 5.3 画面帧如何进入 MCUControl

画面帧进入 `MediaMixer.dll` 的位置是：

```text
MediaMixerImpl_OnVideoFrame @ 0x10004060
```

函数里会递增视频帧计数，并在未暂停/未丢弃的情况下继续转发：

```text
MediaMixerImpl_OnVideoFrame
  -> MediaMixerImpl_ForwardFrameToMcu @ 0x10003E80
  -> MCUControl vtable + 72
```

`MediaMixer.dll` 里没有发现 socket、WinHTTP、WinINet、libcurl 之类直接网络发送调用。这里的职责就是收帧和转交。

## 6. MCUControl.dll 分析

`MCUControl.dll` 是这套媒体引擎的核心调度层。它导入了：

```text
VideoMixer.dll
AudioMixer.dll
MediaEncoder.dll
MediaPackage.dll
MediaDecoder.dll
FontPicture.dll
```

它自身也没有直接网络导入，更多是把帧送进输入、混流、编码、封装这些内部对象。

### 6.1 MCUControl 虚表对应关系

`MCUControlImpl` 主虚表位置：

```text
0x10024A58
```

`MediaMixer.dll` 调用的几个关键虚表槽：

| 虚表偏移 | 实际函数 | 地址 | 说明 |
| --- | --- | --- | --- |
| `+72` | `MCUControlImpl_PushData` | `0x1000E300` | 接收 MediaMixer 转来的帧 |
| `+76` | `MCUControlImpl_AddMixerInput` | `0x1000EBC0` | 添加混流输入 |
| `+80` | `MCUControlImpl_RemoveMixerInput` | `0x10010480` | 移除混流输入 |

### 6.2 帧进入后的内部路径

从字符串和反编译交叉验证后，帧在 MCUControl 里的路径大致是：

```text
MCUControlImpl_PushData @ 0x1000E300
  -> InputOwner_PushData @ 0x10003950
  -> InputOwner_OnDecodedFrame @ 0x10003D40
  -> MixerOwner_OnVidMixerFrame @ 0x1001B7D0
  -> OutputOwner_OnEncodedFrame @ 0x1001EB50
  -> PackageOwner_OnPackagedFrame @ 0x10021240
```

相关函数已经在 IDA 里重命名并加了注释。

从命名和调用关系看，这里已经不是“截图”层面，而是在按媒体帧处理：输入、解码/转换、混流、编码输出、封装。

## 7. MediaPackage.dll 分析

`MediaPackage.dll` 是最后比较关键的一层，因为这里开始出现实际输出格式和写帧调用。

它导入了 FFmpeg 的封装相关函数：

```text
avformat_alloc_output_context2
avio_open
avformat_write_header
av_interleaved_write_frame
av_write_trailer
```

### 7.1 关键函数

| 地址 | 名称 | 说明 |
| --- | --- | --- |
| `0x10006EF0` | `MediaPackageImpl_Init` | 初始化输出，打开 outpath |
| `0x10006BD0` | `MediaPackageImpl_WriteRtmpHeader` | 写 RTMP header |
| `0x10008640` | `MediaPackageImpl_PackageThread` | 封装线程 |
| `0x10009640` | `MediaPackageImpl_WriteVideo` | 写视频 packet |
| `0x100099F0` | `MediaPackageImpl_WriteAudio` | 写音频 packet |

### 7.2 outpath 位置

`MediaPackageImpl_Init` 里可以看到，输出目标来自参数：

```text
option + 14 = 输出类型
option + 15 = outpath 字符串
```

核心逻辑：

```c
avformat_alloc_output_context2(this + 496, 0, format, option + 15);
avio_open(formatCtx->pb, option + 15, 2);
```

这里的 `option+15` 就是最终输出路径。它可能是本地文件路径，也可能是 FFmpeg 支持的 URL，比如 RTMP/RTSP。

### 7.3 支持的输出类型

从 `MediaPackageImpl_Init` 的分支和日志看，支持这些格式：

| type | 格式 |
| --- | --- |
| `1` | M3U8 |
| `2` | MP4 |
| `3` | MKV |
| `5` | RTMP，内部 format 使用 `flv` |
| `6` | RTSP，内部 format 使用 `rtsp` |

相关日志：

```text
Write M3U8 hearder, type=%d outpath=%s
Write MP4 hearder, type=%d outpath=%s
Write MKV hearder, type=%d outpath=%s
Write RTMP hearder, type=%d outpath=%s
Write RTSP hearder, type=%d outpath=%s
```

### 7.4 RTMP 输出

`MediaPackageImpl_WriteRtmpHeader @ 0x10006BD0` 里有非常明确的 RTMP 初始化参数：

```c
av_dict_set(&dict, "live", "1", 0);
av_dict_set(&dict, "timeout", "5", 0);
avformat_write_header(formatCtx, &dict);
```

这说明如果上层选择 RTMP 输出，它会按直播流方式写 header，超时时间为 5。

### 7.5 视频帧最终写出

视频帧最终写出点在：

```text
MediaPackageImpl_WriteVideo @ 0x10009640
```

关键调用：

```c
av_packet_rescale_ts(pkt, ...);
av_interleaved_write_frame(formatCtx, pkt);
```

音频同理：

```text
MediaPackageImpl_WriteAudio @ 0x100099F0
```

也就是说，后台如果接收的是 RTMP/RTSP 流，看到的是已经编码并封装过的视频流，而不是一张张图片文件。

## 8. 最终传输形态判断

从现有逆向结果看，最终传输形态可以这样描述：

```text
源头：周期性屏幕帧
中间：视频帧 / 编码 packet
末端：视频流或视频容器
```

更直白一点：

- 源头确实是一帧一帧抓屏。
- 但它不是把截图单独作为图片上传。
- 后面会走视频编码和封装。
- 最终更接近屏幕录像/直播流。

如果 FPS 比较低，比如 1 FPS，后台看到的是比较稀疏的画面变化；如果 FPS 是 15 或 25，后台看到的就基本是连贯屏幕视频。

## 9. 是否能看到每一秒做了什么

能看到到什么程度，取决于实际 FPS。

如果 FPS 是 1：

```text
每秒大约一帧
```

这种情况下，后台可以看到每秒采样点附近的屏幕状态，但发生在两帧之间的快速变化有可能漏掉。

如果 FPS 是 15 或 25：

```text
66.7 ms 一帧或 40 ms 一帧
```

这就已经接近普通视频流，基本能还原连续操作过程。

所以结论是：它不是无限精度地记录每一个瞬间，但在常见 FPS 下，足够还原考试期间屏幕上的主要操作过程。

## 10. 是否有硬编码后台地址

我用字符串扫描看了这些文件：

```text
CXexam.exe
CXexam副本.exe
DesktopCapture.dll
MediaMixer.dll
MCUControl.dll
MediaPackage.dll
```

没有发现硬编码的：

```text
rtmp://
rtsp://
明确业务上传域名
```

目前能确认的是：

```text
MediaPackageImpl_Init @ 0x10006EF0
option + 15 = outpath
```

也就是说，最终地址更可能是运行时配置、接口返回或上层逻辑拼出来后传进去的，而不是直接写死在这些 DLL 里。

如果后面要确认真实后台地址，最准确的位置不是继续搜字符串，而是运行时看：

```text
MediaPackageImpl_Init(option)
option + 14 = 输出类型
option + 15 = outpath
```

## 11. 关键地址汇总

### DesktopCapture / MediaMixer

| 地址 | 函数 | 说明 |
| --- | --- | --- |
| `0x10002E10` | `MediaMixerImpl_SetParam` | 设置 FPS、码率、分辨率、是否创建采集 |
| `0x10004AB0` | `MediaMixerImpl_CreateDesktopCapture` | 创建并配置屏幕采集 |
| `0x10004060` | `MediaMixerImpl_OnVideoFrame` | 视频帧回调 |
| `0x10003E80` | `MediaMixerImpl_ForwardFrameToMcu` | 转给 MCUControl |

### MCUControl

| 地址 | 函数 | 说明 |
| --- | --- | --- |
| `0x1000E300` | `MCUControlImpl_PushData` | 接收 MediaMixer 转来的帧 |
| `0x10003950` | `InputOwner_PushData` | 输入帧处理 |
| `0x10003D40` | `InputOwner_OnDecodedFrame` | 解码后回调 |
| `0x1001B7D0` | `MixerOwner_OnVidMixerFrame` | 视频混流帧 |
| `0x1001EB50` | `OutputOwner_OnEncodedFrame` | 编码后帧 |
| `0x10021240` | `PackageOwner_OnPackagedFrame` | 封装后帧 |
| `0x1000CD70` | `MCUControlImpl_CreatePackage` | 创建封装输出 |

### MediaPackage

| 地址 | 函数 | 说明 |
| --- | --- | --- |
| `0x10006EF0` | `MediaPackageImpl_Init` | 初始化输出，读取 outpath |
| `0x10006BD0` | `MediaPackageImpl_WriteRtmpHeader` | 写 RTMP header |
| `0x10008640` | `MediaPackageImpl_PackageThread` | 封装线程 |
| `0x10009640` | `MediaPackageImpl_WriteVideo` | 写视频 packet |
| `0x100099F0` | `MediaPackageImpl_WriteAudio` | 写音频 packet |

## 12. 特征码

### MediaMixerImpl_SetParam

地址：

```text
MediaMixer.dll + 0x2E10
```

特征：

```text
55 8B EC 6A ? 68 ? ? ? ? 64 A1 ? ? ? ? 50 B8 ? ? ? ? E8 ? ? ? ? A1 ? ? ? ? 33 C5 89 45 ? 56 57 50 8D 45 ? 64 A3 ? ? ? ? 8B F1 89 B5
```

### MediaMixerImpl_CreateDesktopCapture

地址：

```text
MediaMixer.dll + 0x4AB0
```

特征：

```text
55 8B EC 6A ? 68 ? ? ? ? 64 A1 ? ? ? ? 50 B8 ? ? ? ? E8 ? ? ? ? A1 ? ? ? ? 33 C5 89 45 ? 53 56 57 50 8D 45 ? 64 A3 ? ? ? ? 8B D9 8B 45
```

### MediaPackageImpl_WriteVideo

地址：

```text
MediaPackage.dll + 0x9640
```

定位字符串：

```text
RKCloud::MediaPackageImpl::WriteVideo
```

关键调用：

```text
av_interleaved_write_frame
```

### MediaPackageImpl_WriteRtmpHeader

地址：

```text
MediaPackage.dll + 0x6BD0
```

定位字符串：

```text
RKCloud::MediaPackageImpl::WriteRtmpHeader
```

关键常量：

```text
live = 1
timeout = 5
```

## 13. IDA 标注情况

这次分析过程中，已经把主要语义写进 IDA：

```text
D:\chaoxing Exam\MediaMixer.dll.i64
D:\chaoxing Exam\MCUControl.dll.i64
D:\chaoxing Exam\MediaPackage.dll.i64
```

写入内容包括：

- 关键函数重命名
- 函数原型
- 参数偏移说明
- 屏幕帧链路注释
- 伪代码级语义说明

后面继续看 IDA 的时候，可以直接从这些函数名往下跳，不用重新从 `sub_xxx` 猜。

## 14. 还不能静态确认的内容

目前还有两个值不能只靠静态 DLL 确认：

1. 实际 FPS  
   需要看运行时传给 `MediaMixerImpl_SetParam` 的 `param+12`。

2. 实际输出地址  
   需要看运行时传给 `MediaPackageImpl_Init` 的 `option+15`。

这两个不是“不存在”，而是没有硬编码在当前分析到的 DLL 里。它们更像是由上层程序在运行时传入。

## 15. 总结

这套屏幕采集链路的设计比较完整：先用 GDI 抓屏，再按媒体流方式处理，最后封装成视频输出。它不是简单截图上传，也不是只做本地检测。

比较准确的描述应该是：

```text
按 FPS 周期采集屏幕画面，
再编码封装为视频流或视频文件，
最终写到运行时指定的 outpath。
```

如果输出类型是 RTMP 或 RTSP，那么后台拿到的就是连贯视频流；如果输出类型是 MP4/M3U8/MKV，那就是本地或远端文件/分片形式的视频封装。无论哪种，最终形态都不是单张图片，而是视频。
