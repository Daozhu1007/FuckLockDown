# FuckLockDown

针对 **Respondus LockDown Browser 2.1.6.03（x64）** 的版本锁定运行期研究仓库。

仓库包含两个伴随启动器、C# 源码、构建与夹具测试，以及 2026 年 11 月 FullBypass 工作的分析记录。启动器创建原版浏览器进程，并有选择地修改内存状态；不会替换磁盘上已安装的 EXE、DLL 或驱动。

**[English README](README.md)**

## 支持的构建

| 组件 | SHA-256 |
|---|---|
| `LockDownBrowser.exe` | `635ea16e065539f2169121c8666be4095d7c7ab1eeeaad5e21ba73a84aab0582` |
| `LockDownBrowser.dll` | `2a5c1090286f7085ce1d3227ce44479db27520e529bd8f8e35011b0d5a4c9700` |

EXE 的文件版本与产品版本均为 `2.1.6.03`。其他版本或架构会在创建进程前被拒绝。仓库中的地址不能跨构建复用。

## 启动器

| 构建 | 范围 |
|---|---|
| [`LockDownBrowser.NoProcessGate.exe`](rewrite/dist/LockDownBrowser.NoProcessGate.exe) | 清空解密后的进程规则表，并阻止周期进程扫描武装。这是较早的 v2 行为。 |
| [`LockDownBrowser.FullBypass.exe`](rewrite/dist/LockDownBrowser.FullBypass.exe) | 在 v2 基础上增加 IAT 重定向、Hook DLL 中和、关闭闩、检测状态清零和启动器中介退出。 |

两个启动器都需要管理员权限，以及已安装的受支持浏览器版本。已提交 EXE 的哈希见 [`rewrite/dist/SHA256SUMS`](rewrite/dist/SHA256SUMS)。

## FullBypass 原理

目标包含分布在混淆 `.text` 岛中的自校验守卫网络。失败守卫汇入 RVA `0x380340` 的共享处理器，输出“损坏，请重装”错误并调用 `_exit(1)`。运行期探针显示，选中的可执行区域写入会在约 2.5–5 秒内被检测到。把处理器入口改成 `ret` 的组合实验也以访问违规结束。

FullBypass 不写受守卫字节，而是重定向到探针窗口中未被拒绝的表面：

| 层 | 实现 |
|---|---|
| 进程策略 | 清空 1,166 条规则和 2,830 个匹配串，抑制周期扫描武装标志。 |
| EXE 导入 | 重定向九个 API：进程终止、显示亲和性、剪贴板、Raw Input、注册表和服务 API。 |
| 主窗关闭 | 为浏览器的 `CEFCLIENT` 窗口安装 `DestroyWindow` 过滤器，其他窗口放行。 |
| Hook DLL | 将 DLL RVA `0xf260` 的 `SetWindowsHookExA` 槽重定向到 DLL 自身 RVA `0x29cd` 的 `xor eax, eax; ret` gadget。 |
| 关闭闩 | 向零初始化的 `.data` 槽 RVA `0xcff1b8` 写入原版值 `0x67932`。 |
| 检测状态 | 每 250ms 清空固定标志矩阵；退出密码只记录长度与 SHA-256 指纹。 |
| 关闭流程 | 第二次运行 `--stop`，恢复原 `DestroyWindow` 槽并投递 `WM_CLOSE`，让浏览器走自身关闭链。 |

槽位和预期字节见 [`rewrite/src/Neutralization.cs`](rewrite/src/Neutralization.cs)。

## 验证

### 自动测试

在 Windows x64、系统自带 .NET Framework 编译器和 Python `pefile` 环境下：

```powershell
python rewrite/build.py
python -m unittest discover -s rewrite/tests -p "test_*.py" -v
```

当前执行 **17 项测试**，全部使用自建无害夹具，覆盖远程内存修改、磁盘镜像不变、参数转发、过期目标拒绝、启动时序、清理和目标发现。测试不启动 LockDown Browser，也不直接覆盖 `Neutralization`。

隔离重建：

```powershell
python rewrite/build.py --output-root .build-check
$env:NPG_TEST_BUILD_MANIFEST = (Resolve-Path .build-check/test-artifacts/build.json)
python -m unittest discover -s rewrite/tests -p "test_*.py" -v
```

重建结果不保证与已提交 EXE 逐字节一致；应使用 manifest 校验和夹具测试验证。

### 运行期证据

- `textprobe-tp2.jsonl`：写入 `.text` RVA `0x22cf69` 后约 4.7 秒以 code 1 退出。
- `hook-probe3.jsonl`：捕获 `ExitProcess(1)`、CRT 返回链和 RVA `0x38040c` 的陈旧返回地址。
- `decap1.jsonl`：`.text` 探针与处理器入口 `ret` 的组合实验以 `0xC0000005` 结束；不能单独归因于 `ret`。
- `datadprobe1.jsonl`：IAT 区与 `.data` 闩探针在关闭实验前存活约 238 秒。
- `fbverify4.jsonl`：九个重定向、DLL Hook 写入、关闭闩和主窗过滤器全部安装；`--stop` 后记录 `child_exit code 0`，退出前容忍了一条 policy-watch 错误。

较早的 `fbverify` 运行保留了退出竞态及修复过程，并非每次都是干净验收。现场剪贴板、服务和注册表检查另有记录，不能假定每个 JSONL 都包含这些事件。

### 91 项覆盖

当前分类为：

- **52 项已灭**，包括绕开守卫网络；
- **19 项半灭**，检测或枚举仍在，但执法被吸收；
- **8 项不动或不适用**；
- **12 项开放**。

该矩阵是设计与可达性分类，不是 91 次独立自动测试。开放项包括浏览器导航管控、Monitor 摄像、覆盖窗、任务栏行为和前台焦点强制。逐项依据见 [覆盖报告](rewrite/FULLBYPASS-REPORT.md)。

## 使用

在管理员 PowerShell 中：

```powershell
# 只读校验目标
.\rewrite\dist\VerifyVersion.exe

# 启动 FullBypass，并保持启动器运行
.\rewrite\dist\LockDownBrowser.FullBypass.exe --log .\fullbypass.jsonl

# 请求浏览器关闭
.\rewrite\dist\LockDownBrowser.FullBypass.exe --stop
```

日志不记录浏览器 URL 或转发参数。退出密码只保存长度和 SHA-256 指纹。`--stop` 只发起关闭请求，最终退出码由常驻启动器的 `child_exit` 事件记录。

## 研究资料

- [FullBypass 覆盖报告](rewrite/FULLBYPASS-REPORT.md)
- [最终状态与复跑记录](rewrite/RESUME-STATUS-2026-11-26.md)
- [守卫网络分析](research/guard-network.md)
- [静态分析概览](research/static-analysis.md)
- [Hook DLL 中和分析](research/dll-hook-neutralization.md)
- [EXE 补丁位点测绘](research/text-patch-map.md)
- [精选运行期 trace](research/evidence/)

## 仓库结构

```text
rewrite/
  dist/                启动器、校验器、计划和协议辅助脚本
  src/                 C# 实现
  plans/               版本锁定指纹
  tests/               无害夹具与发现测试
  lab/                 历史实验工具和凭证
  FULLBYPASS-REPORT.md 91 项覆盖矩阵
  RESUME-STATUS-*.md   分日期实现与实验记录
research/
  evidence/            脱敏后的精选 trace
  *.md                 逆向分析笔记
```

原版安装包、厂商载荷转储、虚拟机镜像、凭证和生成的实验截图不属于本次发布内容。
