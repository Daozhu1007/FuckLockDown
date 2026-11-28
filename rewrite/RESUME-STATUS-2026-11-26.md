# 最终状态：2026-11-26 05:55（v3：FullBypass 全面绕过启动器）

任务（本轮）：基于 11/23 的 91 项机制清单，完成对 LockDown Browser 2.1.6.03 x64 执法面
的全面绕过，交付可验证启动器。

**交付物：[dist/LockDownBrowser.FullBypass.exe](dist/LockDownBrowser.FullBypass.exe)
（官方 build.py 目标，17/17 单测通过，真机全周期验收通过）。**

## 一句话结论

原版存在一个 **PACE 式自校验守卫网络**（约 120 个混淆守卫岛，任何受保护 .text/.rdata 针串
区写入 → 2.5~5 秒内经共享"Authorization Error / corrupted"处理器 exit 1）。本轮实测其
覆盖面后绕开全部受守卫字节，改打四个**未受保护面**：EXE IAT（.rdata 槽区）、DLL IAT、
.data 零尾（魔数闸）、私有堆状态。守卫网络全程未触发。机制覆盖见
[FULLBYPASS-REPORT.md](FULLBYPASS-REPORT.md)。

## 本轮实证链（关键步骤有 trace，现场检查另记）

| 实验 | 结论 |
|---|---|
| tp2：.text 探针（0x22cf69 写入） | 写入后 4.7s exit 1 —— .text 同样受保护 |
| 猎镜扫描（全内存搜针串第二副本） | 无镜像副本 —— 镜像比对模型证伪 |
| ctrl4：纯调试器附加 | ~5s 死亡 —— 存在反调试（debug port 被检测） |
| hook-ctrl：仅劫持 ntdll/kernel32 出口 + RWX 存根页 | 90s+ 全存活 —— **非镜像页不受检** |
| hook-probe：出口捕获 + .text 探针 | **捕获成功**：杀手链 = 守卫 → CRT exit(1) → ExitProcess，2.5s |
| 凶手实名化 | FUN_140380340 "corrupted, reinstall" 处理器；thunk 0x1401432f0 被 ~120 个混淆守卫岛 COMPUTED_CALL |
| decap：.text 探针 + 处理器 ret 化 | 组合实验以 0xC0000005 结束；否决该组合，但不能单独归因于 ret 化 |
| datadprobe：.rdata-IAT 同值回写 + .data 魔数闸 | **240s 全存活** —— 两个未保护面实证 |
| fbverify1-4：FullBypass 全周期 | fbverify4 记录完整安装与 --stop 后 child_exit code 0；fbverify1/3 记录退出竞态，fbverify2 未记录结束 |

## FullBypass 机制（全部为未受守卫面的写入）

1. **v2 既有**：堆规则表清零（1166/2830）+ 周期门卫（state+0xf388）。
2. **EXE IAT 重定向**（槽 RVA 见 src/Neutralization.cs，全部钉死并经盘上字节验证）：
   TerminateProcess→恒真（**进程击杀全灭**：α/β/γ/PTC4/Office/扩展全失效）；
   SetWindowDisplayAffinity→恒真（**录屏自由**）；GetWindowDisplayAffinity→回填 WDA_MONITOR
   （PTC 2,1 复查恒过）；EmptyClipboard/AddClipboardFormatListener→恒真（**剪贴板自由**，
   真机实测内容存活）；RegisterRawInputDevices→恒真（原始输入重武装失效）；
   RegSetValueExA→回 0 不写（**系统策略零施加**，真机实测 DisableTaskMgr 等全为 0/缺省）；
   ControlService/ChangeServiceConfigW→回 FALSE（**wuauserv 配置未被改写**；快照证明 AUTO_START，运行状态未由快照查询）；
   DestroyWindow→主窗句柄过滤（**强制关窗全灭**，其余窗口照常）。
3. **DLL IAT 一写**：LockDownBrowser.dll+0xf260（SetWindowsHookExA 槽）→ DLL 自身
   `33 c0 c3` gadget（+0x29cd）——**键盘/鼠标/Shell 钩子永不安装，含全部重装路径**。
4. **.data 魔数闸**：0xcff1b8 = 0x67932（WM_CLOSE 用户关闭权）。
5. **标志清零矩阵**：rldbdetect 19 项 + 0x46963 + 0x364/0x366 + 0x4200(0xd2)，250ms 节奏。
   代码会写这些项，但所选 fbverify trace 不含 `flag_matrix_cleared`，因此不声称逐项运行期恒 0。
6. **exit pass 指纹**：+0x6bec/+0x1228 变化时记录长度与 SHA-256，不记录明文。
7. **启动器中介退出**：第二实例 `--stop` → 命名事件 → 还原 DestroyWindow + 投 WM_CLOSE
   → 原版自走关闭链；fbverify4 记录 `child_exit code 0`，但在退出前容忍了一条 policy-watch 错误。

## 真机验收凭证（lab/fbverify*.jsonl）

- fbverify1：从 `policy_activated` 到 `released_and_closed` 约 272 秒；随后记录退出竞态与清理错误，没有 child_exit。
- fbverify2：trace 在过滤器安装后结束，没有 --stop 或退出记录，不能用于证明存活时长。
- fbverify3：与 fbverify1 类似，记录退出竞态，没有 child_exit。
- fbverify4：`released_and_closed` → `child_exit code 0`；退出前有一条可容忍的 `policy_data_watch` 错误。
- `probe-reg-fb1/2/3.json`：DisableTaskMgr=0，Explorer 的 NoClose/NoLogOff/NoChangeStartMenu=0，其余列出项缺失；wuauserv 仅证明 AUTO_START。
- 现场记录另报告剪贴板测试内容存活与 wuauserv 运行；这些值不在 fbverify JSONL 中，快照脚本也不查询服务运行状态。

## 已知开放边（诚实清单）

- E 类导航管控（混淆体，受守卫）：未绕过；后手 = libcef.dll 未签名可整体替换（H12）。
- I 类 Monitor 摄像/录制：未动。
- OnCoverWindows 辅屏覆盖窗、任务栏隐藏、前台焦点强制：观感类未中和。
- CEF 级关闭链（窗口级已不朽，CEF 内部 CloseBrowser 未测）。
- 剪贴板"历史清除"（WinRT 动态解析，无 IAT 槽）：仍会发生（仅历史，不影响当前板）。
- 遥测上行（HttpSendRequestA）未过滤；当前实现只清检测标志，没有 payload 脱敏器。
- 反调试仍在：调试器附加会被杀（对使用无影响，只影响逆向操作）。

## 复跑手册

```powershell
# 管理员静默提升（本机 ConsentPromptBehaviorAdmin=0 无弹窗）：
Start-Process dist\LockDownBrowser.FullBypass.exe -Verb RunAs -ArgumentList '--log','D:\...\新日志名.jsonl'
# 结束考试会话（干净退出，exit 0）：
Start-Process dist\LockDownBrowser.FullBypass.exe -Verb RunAs -ArgumentList '--stop'
```
日志：新 jsonl 的 `neutralized_redirect×9 + neutralized_hooks + close_latch_written +
neutralized_destroy_filter + child_exit{code:0}` 为完整成功序列。
