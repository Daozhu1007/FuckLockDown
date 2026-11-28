# LockDown Browser 2.1.6.03 — Hook DLL（LockDownBrowser.dll）钩子中和分析报告

- 分析日期：2026-11-26。目标：`C:\Program Files\Respondus\LockDown Browser\LockDownBrowser.dll`（SHA-256 前 16 位 `2a5c1090286f7085`，与 findings.md:12 台账一致）。
- 工具链：既有 REA/Ghidra 产物（`<static-analysis archive>/LD-A/`）+ 本轮 4 次 Ghidra 12.1.4 headless 增量扫描（持久工程 `<workspace>/LD-A/ghidra-proj\{dll,exe}`，脚本 `<workspace>/LD-A/tools\ghidra-scripts\{DLLScan,DLLScan2,EXEScan,EXEScan2}.java`，原始输出 `<workspace>/LD-A/tools\out\{dll-scan,dll-scan2,exe-scan,exe-scan2}.txt`）+ 本轮 PE 手工解析（节表/导入表/资源）。
- 证据引用格式：`文件:行号`（既有产物）或 `Ghidra 地址 + 机器码`（本轮 dump）。凡未经字节级确认的推断均显式标注 **[不确定]**。

## 0. 本轮勘误与关键新事实（相对 findings.md / section-1-hooks.md）

1. **任务描述中的 `.fptable` RVA 0x4f7c000 属于主 EXE，不属于 DLL。**
   - DLL PE 节表（本轮手工解析，与 dll-scan.txt:2-10 一致）：`.cldb` VA=0x18001c000 VSZ=0x18 RAW=0x19600；**`.fptable` VA=0x18001d000（RVA 0x1d000）** VSZ=0x100 RAW=0x19800，文件内 256B 全零（本轮验证：`d[0x19800:0x19a00]==0`），无任何重定位项指向它。
   - EXE PE 节表（本轮手工解析）：`.fptable` **VA=0x144f7c000（RVA 0x4f7c000）** VSZ=0x100，紧邻 `.mfrt`（VA=0x140d46000，VSZ 0x4236000 的 66MB 虚拟段，磁盘仅 0x200）。
   - 两个模块的 `.fptable` 是**同一个东西**：静态链接 UCRT 的"downlevel API set 解析函数指针缓存"（见问题 A），与钩子完全无关。
2. **`.cldb` 三个 HHOOK 槽的文件默认值是 1，不是 0。** 文件偏移 0x19600 起 24 字节 = `01 00 00 00 00 00 00 00` × 3（本轮解析）。即 DLL 刚加载时 `DAT_18001c000/08/10 == 1`：首次卸载路径会对伪句柄 1 调 UnhookWindowsHookEx（失败被忽略）；未被 EXE 导入的状态查询导出 CLDBDoSomeOtherStuffs 在"从未装钩"的进程里也会回报"三钩齐在"（0x1c00）——DLL 私有簿记从出厂起就与真值脱钩（对应 section-1-hooks.md:135 的结论，此处给出文件级证据）。
3. **section-1-hooks.md:178 把 RegisterRawInputDevices 的 dwFlags=1 认作 RIDEV_INPUTSINK 是错的。** 1 = RIDEV_REMOVE（INPUTSINK=0x100）。FUN_14023cdb0 的 param≠0 分支是对鼠标(usUsage=2)+键盘(usUsage=6)两个 RAWINPUTDEVICE 执行 **RIDEV_REMOVE 注销**，不是注册监听（字节见 §E 与 exe-scan2.txt:1-35 区域、exe-scan.txt 原始指令 14023d0be-14023d0fa）。
4. **findings.md:58-63"三钩均安装"是 DLL 能力描述，不是调用方事实证明。** 本轮证明 EXE 静态导入的 4 个导出中只有 2 个（CLDBDoSomeStuff / CLDBDoSomeOtherStuff），且**全 EXE 25,496 个函数、全部反汇编代码中没有任何指令引用 CLDBDoSomeStuff 的 IAT 槽 0x140b1a930**（getReferencesTo=0；全文件原始扫描该 VA/RVA 只命中 PE 导入描述符自身，见 §B4）。但该导入之所以存在，说明链接期一定有代码引用它——指向 WinWin/mfrt 虚拟化路径（§B4、§E）。**[不确定：虚拟机路径最终是否真调用 CLDBDoSomeStuff，静态不可证]**

---

## A. `.fptable` 到底是什么、谁读谁写？

### A1. DLL 的 `.fptable`（VA 0x18001d000，256B，R/W，文件全零）

**结论：它不是钩子回调选择表。它是静态链接 UCRT 的 downlevel API 解析缓存（32 个 qword 槽的 FARPROC 表），由 UCRT 自己写、自己读，与 Hook DLL 的业务逻辑零关联。**

全程序交叉引用扫描（dll-scan.txt:49-62，共 12 条引用；扣除 2 条 PE 节头解析噪声——dll-scan2.txt:254-261 证明 0x1800002bc/0x2e4 是 `.cldb`/`.fptable` 节表头内的 VirtualAddress 字段字节，非代码）后，全部引用都落在 CRT 簇 0x180008xxx：

| 引用 | 函数 | 语义 |
|---|---|---|
| 0x180008b1b/0x180008b32/0x180008b54/0x180008b63 | FUN_180008a18 | **写入方**（见下） |
| 0x180008c2c | FUN_180008c28 | 读槽[0]（AreFileApisANSI） |
| 0x180008e13 | FUN_180008e00 | 对整页调 VirtualProtect 并写槽（模式 2=RO） |
| 0x180008c8c | FUN_180008c8c | 槽[3] trampoline：`MOV RAX,qword ptr [0x18001d018]; JMP RAX` |
| 0x180008e34 | FUN_180008e30 | 槽[3] 查询（==-1 → 返回 0） |
| 0x180008cbc / 0x180008da6 / 0x180008bd2 | FUN_180008ca8 / FUN_180008d9c / FUN_180008bcc | 读槽[18]/[20]/[26] |

FUN_180008a18 反编译（dll-scan2.txt:21-92，证据级）：

```
__acrt_lock(0xe);
VirtualProtect(&DAT_18001d000, 0x100, 4 /*PAGE_READWRITE*/, &old);   // dll-scan.txt:52-56 上下文
(&DAT_18001d000)[param_1] = (resolved==0 ? -1 : resolved);           // LOCK/XCHG 原子安装
VirtualProtect(&DAT_18001d000, 0x100, 2 /*PAGE_READONLY*/, &old);
```

写入值的语义：真实函数指针 = 已解析；0 = 待解析（下次重试）；**-1 = 永久解析失败 → 走 downlevel 退化路径**。解析来源是 `LoadLibraryExW(api-ms-…/ext-ms-…, LOAD_LIBRARY_SEARCH_SYSTEM32)` + `GetProcAddress`（dll-scan2.txt:61-91）。

**槽位布局（32×8B，本轮从各读取方反编译拼出）：**

| 槽号 | 偏移 | 内容 | 证据 |
|---|---|---|---|
| [0] | +0x00 | `AreFileApisANSI` | FUN_180008c28：`FUN_180008a18(0,"AreFileApisANSI",…)`（dll-scan2.txt:111） |
| [3] | +0x18 | `FlsGetValue2`（trampoline 目标） | FUN_180008c8c `JMP [slot]`；DLL 字符串 0x180010de8 `FlsGetValue2`（dll-scan.txt 串表） **[名称归属：依据串表顺序推断，调用点字节未逐一展开]** |
| [18] | +0x90 | `LCMapStringEx` | FUN_180008ca8：`FUN_180008a18(0x12,"LCMapStringEx",…)`（dll-scan2.txt:153） |
| [20] | +0xa0 | `LocaleNameToLCID` | FUN_180008d9c 同构调用；串表 0x180010e18 |
| [26] | +0xd0 | `AppPolicyGetProcessTerminationMethod` | FUN_180008bcc 同构；串表 0x180010e30 |

配套字符串簇（dll-scan.txt:1211-1249）：`api-ms-win-core-fibers-l1-1-1 / api-ms-win-core-synch-l1-2-0 / kernel32 / FlsAlloc / FlsFree / FlsGetValue / FlsSetValue / InitializeCriticalSectionEx / AreFileApisANSI / FlsGetValue2 / LCMapStringEx / LocaleNameToLCID / AppPolicyGetProcessTerminationMethod`——教科书式的 UCRT downlevel 解析器常量表。

**钩子档位选择与 .fptable 无关**：键盘过滤器选择树是 EXE 传入的 flags 双字内联位测试，原始字节（dll-scan.txt:499-509）：

```
180001037  0fbae20f  BT EDX,0xf     ; bit15 → FUN_1800016f0
180001064  0fbae209  BT EDX,0x9     ; bit9  → FUN_1800017c0
180001073  0fbae208  BT EDX,0x8     ; bit8  → FUN_1800014a0
180001082  0fbae20e  BT EDX,0xe     ; bit14 → FUN_1800013a0；否则 FUN_1800018e0
```
（CLDBDoSomeStuff 内同树在 0x180001143-0x180001199；与 hookdll-3919.json / section-1-hooks.md:9-17 一致。）**不存在任何"EXE 往 .fptable 写 13a0/14a0/…"的机制。**

### A2. EXE 的 `.fptable`（VA 0x144f7c000，RVA 0x4f7c000——即任务描述中那个 RVA 的真正归属）

同构、同用途：读取方 FUN_140ab1b08 `MOV RAX,[0x144f7c000]; CMP RAX,-1`、FUN_140ab2264 `MOV RAX,[0x144f7c000]; TEST RAX,RAX`（exe-scan.txt:640-644），邻接字符串 `AreFileApisANSI` @0x140bdbe70（本轮 .rdata 读取）。引用来源：protector-refs.txt:448-455（FUN_140ab189c/140ab1b08/140ab2264/140ab240c + 1 条节头噪声）。写入方同为 EXE 内静态 UCRT 解析器。**中和钩子时不要动这两个 .fptable——写坏它只会让 CRT 的 locale/字符串函数退化或崩溃，对钩子零收益。**

---

## B. `CLDBDoSomeStuff(int*)` 的 flags 从哪来？EXE 哪些字节决定装/不装、装哪档？

### B0. DLL 侧接口面（先钉死"位清零=不装"的判定）

- **EXE→DLL 静态导入只有 2 个函数**（本轮解析 EXE 导入表，.rdata 描述符 @RVA 0xcbc0fc，文件 0xcbad0c 区）：
  - `?CLDBDoSomeStuff@@YAHPEAH@Z` → **IAT 槽 VA 0x140b1a930**
  - `?CLDBDoSomeOtherStuff@@YAHPEAH@Z` → **IAT 槽 VA 0x140b1a938**
  - CLDBDoSomeOtherStuffs（查询）、CLDBDoYetMoreStuff（鼠标重装）**未被导入**（EXE 全文件字符串搜索零命中）。
- **flags 位清零 ⇒ 不装（字节级证据）**：
  - CLDBDoSomeOtherStuff：`18000102d 8b13 MOV EDX,[RBX]; 18000102f 85d2 TEST EDX,EDX; 180001031 0f848d000000 JZ 0x1800010c4` —— **整双字为 0 ⇒ 跳过 SetWindowsHookExA，纯卸载/不装**。注意判定是"≠0 即装"——任何非零值（不必含 0x40）都会装键盘钩子。
  - CLDBDoSomeStuff：`18000113b a840 TEST AL,0x40; 18000113d 0f8428010000 JZ 0x18000126b` —— bit6 清零 ⇒ 只走卸载路径。安装路径对键盘/Shell 无条件安装（仅 0x40 一个门），鼠标档由 0x2000/0x80 位选过滤器（且 0x2000 置位时存在**双装句柄泄漏缺陷**，见 D-方案3 与 section-1-hooks.md:114）。

### B1. EXE 唯一可见的调用链与 flags 拼装（全部字节级确认）

EXE 全部静态代码里对两个 IAT 槽的引用：
- 0x140b1a938（DoSomeOtherStuff）：**恰好 1 处** —— `14023d182 ff15b0d78d00 CALL qword ptr [0x140b1a938]`（exe-scan.txt:4-6）。
- 0x140b1a930（DoSomeStuff）：**0 处**（见 B4）。

flags 在 FUN_14023cdb0 的局部 [RBP+0x50] 拼装（exe-scan.txt:1110-1134，原始指令）：

```
14023d115  b840000000       MOV EAX,0x40
14023d11a  894550           MOV [RBP+0x50],EAX          ; 基值 0x40 = 常量，非状态字节
14023d11d  4438a159040000   CMP byte ptr [RCX+0x459],R12B   ; RCX = [0x140cfef90]
14023d124  7418             JZ  0x14023d13e
14023d126  c7455040010000   MOV [RBP+0x50],0x140        ; +0x459≠0 → 档位 0x140（bit8）
14023d12d  c6815b04000001   MOV byte ptr [RCX+0x45b],1  ; 写镜像"已按此档武装"
14023d13e  4438a15a040000   CMP byte ptr [RCX+0x45a],R12B
14023d145  740e             JZ  0x14023d155
14023d147  0fbae80e         BTS EAX,0xe                 ; +0x45a≠0 → |=0x4000（bit14）
14023d14e  c6815c04000001   MOV byte ptr [RCX+0x45c],1
14023d155  488b05241eac00   MOV RAX,[0x140cfef80]
14023d15c  83b88004000051   CMP dword ptr [RAX+0x480],0x51
14023d163  7519             JNZ 0x14023d17e
14023d165  83b8dc12000069   CMP dword ptr [RAX+0x12dc],0x69
14023d16c  7510             JNZ 0x14023d17e
14023d16e  c7455040020000   MOV [RBP+0x50],0x240        ; → 档位 0x240（bit9 严白名单）
14023d177  4533e4           XOR R12D,R12D               ; param_1==0 时
14023d17a  44896550         MOV [RBP+0x50],R12D         ; flags=0 → 纯卸载
14023d17e  488d4d50         LEA RCX,[RBP+0x50]
14023d182  ff15b0d78d00     CALL qword ptr [0x140b1a938] ; CLDBDoSomeOtherStuff(&flags)
```

### B2. 决定"装不装/装哪档"的 EXE 状态字段（正是任务问的 offset）

| 全局基址（.data） | 偏移 | 类型 | 作用 | 证据 |
|---|---|---|---|---|
| `DAT_140cfef90`（0x140cfef90） | **+0x459** | byte | ≠0 ⇒ 键盘档位 0x140（DLL bit8 → FUN_1800014a0 Win 键"吞上放"状态机档） | 14023d11d-126 |
| `DAT_140cfef90` | **+0x45a** | byte | ≠0 ⇒ 档位 |=0x4000（DLL bit14 → FUN_1800013a0 基础/宽松档，放行注入键） | 14023d13e-14e |
| `DAT_140cfef90` | **+0x45b / +0x45c** | byte | 镜像标记：按对应档武装过则写 1；启动重武装门用它防重复 | 14023d12d/14e；启动门 14022da4b/14022da66 |
| `DAT_140cfef90` | **+0x460** | dword | 会话门：启动重武装要求 ≠0；0x41b 投递要求 ==0（互斥门） | 14022da42/14022da5d；14006d069 区 exe-scan2.txt:1792 |
| `DAT_140cfef80`（0x140cfef80） | **+0x480** | dword | 页面/上下文状态码（观测值 0x51 'Q'、0x5b '['…） | 14023d15c；FUN_14006c770 内多处 |
| `DAT_140cfef80` | **+0x12dc** | dword | 子状态码（0x69 'i'、0x37 '7'、4、5…） | 14023d165；exe-scan2.txt:1771/1784 |

- **+0x459/+0x45a 的来源（本轮新定位）**：FUN_14022b1b0（启动环境构建，含 utilman.exe IFEO 删除与 MiraCast 探测——exe-scan2.txt:233-238）在遍历 `[DAT_140cfef90+0xb08]`（条目数 `+0xb20`，0x20 步长 std::string 数组——显示设备/环境名列表）时逐条 `FUN_140a99e30(entry, name)` 比较并 OR 累加：`*(byte*)(cfef90+0x459) |= (cmp(entry, res(0xd,0xc06))==0)`、`*(byte*)(cfef90+0x45a) |= (cmp(entry, res(0xd,0xc19))==0)`（exe-scan2.txt:294-307；写回点 14022b5e0/14022b620，另有一处硬写 `MOV byte [RAX+0x45a],1` @14022c446）。**即：键盘档位开关由显示/环境栈特征（自定义资源束 0xd 表 0xc06/0xc19 号串）决定**。串内容未提取（非标准 RT_STRING，自定义资源束）**[不确定：比较极性以 FUN_140a99e30 为 _wcsicmp 类推断]**
- **"flags=0 时是否完全不装钩子"判定**：是——键盘路径整双字为 0 ⇒ 不装（B0 字节）；总装路径 bit6=0 ⇒ 只卸载。但**没有任何"清一个位就不装"的中间态**：0x40 是 FUN_14023cdb0 内的立即数（14023d115），不是可写状态；状态字节只能切换档位，不能阻止安装。要"不装"只有三条路：让调用参数为 0（WM_COMMAND 0x41b lParam=0 / 五个调用点之一）、断 IAT、断 DLL 侧 SetWindowsHookExA。

### B3. 五个调用点全景（谁在什么时机调 FUN_14023cdb0）

exe-scan.txt:2331-2342（±16 条指令上下文）：

| # | 调用点 | 参数 | 触发时机 | 门控 |
|---|---|---|---|---|
| 1 | FUN_140190cb0 @ **0x140191705** | `param_4 != 0`（WM_COMMAND 0x41b 的 lParam） | 主 WndProc 收到 `WM_COMMAND(0x111)`、wParam 低字 = **0x41b** | 见 §E；日志串 "Re-enabled keyboard hook"/"Disabled keyboard hook" @0x140b3a588/0x140b3a5a8（14019170a-14019171f CMOVZ 选择） |
| 2 | FUN_14022b1b0 @ **0x14022da72** | R12D **[不确定：推断为 1=武装]** | 启动环境构建尾段（K32EnumProcessModules 之后） | `(+0x459≠0 && +0x460≠0 && +0x45b==0) ∥ (+0x45a≠0 && +0x460≠0 && +0x45c==0)`（14022da39-14022da6d，反编译 exe-scan2.txt:1440-1444） |
| 3 | FUN_1401c6160 @ **0x1401c62d2** | 0（卸载） | HelpCenter 导航路径 | `+0x460 != 0`（1401c62c7-1401c62d2） |
| 4 | FUN_1401bd380 @ **0x1401bd4cc** | 0（卸载） | Mic-test/监视器预启动导航（串 "MonitorPrestartNavigation"/"Microphone test …" @0x140b3d130/150/170，本轮 .rdata 读取） | 无（顺带 FUN_1402424c0、+0x6bb4=1、+0x6bb8=R14D） |
| 5 | FUN_1401f9a90 @ **0x1401fa0f6** | 0（卸载） | 启动链接处理（先写 +0x46881=1、cfef80+0x29a8=1） | 无 |

### B4. 总装导出 CLDBDoSomeStuff 的调用方：静态不可见，指向虚拟机路径

- IAT 槽 0x140b1a930 **零静态引用**（exe-scan.txt:2-3 空节）；全 EXE 文件原始扫描其 VA/RVA 常量，唯一命中 = PE 导入描述符自身的 FirstThunk 字段（RVA 0xcbc10c，上下文 `… e0 ca cb 00 | 00 00 00 00 | 00 00 00 00 | 28 f2 cb 00 | 30 a9 b1 00`——OFT/Name/FT 三元组，本轮解析）。
- x64 链接器只为被引用的符号生成 IAT 项；零调用点却保留导入 ⇒ 引用存在于**链接器看得见、反汇编看不见**的代码 = WinWin 虚拟化体。佐证：WinMain（FUN_14018e7b0）@14018f435 `LEA RDX,[0x140cff30c]; MOV ECX,0x1; CALL 0x14023c0c0`（exe-scan2.txt:68-70）→ FUN_14023c0c0 的混淆体在栈上拼出参数后 `LEA R9,[R14+0x777c]; JMP R9`（0x14023c359-360，原始字节 `4d8d8e7c770000 41ffe1`，exe-scan2.txt:31-32）——不透明尾跳进入运行期目标；FUN_14023cdb0 尾部同样有 offcut 接续 `func_0x00014023d31f` 与调用图混叠（exe-scan.txt:10-23）。
- **结论：EXE 侧"装不装钩子"的最终位不止 §B2 的状态字节，还包括一段静态不可审计的 VM 决策。任何只压状态字节的方案都无法覆盖它**（这是 D 里方案 1 被否的关键）。**[不确定：VM 是否真调 CLDBDoSomeStuff——但鼠标锁在野外版本的行为与导入存在的事实共同支持"会调"这一工作假设；运行期验证法见 D 末尾]**

---

## C. DLL 有没有完整性自检？.text 会不会被 EXE/驱动校验？

**结论：DLL 自身零自检；其内容不在任何已证据化的校验范围内。可以按数据写方案安全改它的 IAT/导入名（文件级改写会破坏 Authenticode 签名，但没有任何组件验证该签名）。**

1. **DllMain 是一行存根**：`180001bb0: 48890d197f0100 MOV qword ptr [0x180019ad0],RCX; b801000000 MOV EAX,1; bbc RET`（dll-scan.txt:863-865）——只保存 hinstDLL（后续所有 SetWindowsHookExA 的 hMod 实参，dll-scan.txt:1090-1097 八处 READ），返回 TRUE。入口链 0x180001ed4 → FUN_180001dac → FUN_180001bc0/FUN_180001c10 全部是纯 MSVC `__scrt_dllmain*` 粘合（dll-scan.txt:148-364；函数清单 68-109 行可见 `__scrt_acquire_startup_lock / __scrt_dllmain_after_initialize_c / __vcrt_* / __security_check_cookie`），无任何自校验逻辑。
2. **非 CRT 代码全量清点**（<0x180003000，dll-scan.txt:68-87）：4 导出 + 8 过滤器 + DllMain 存根 + CRT 粘合，全部已审。没有任何函数回读 .text 计算哈希；**导入表只有 USER32×5（UnhookWindowsHookEx/SetWindowsHookExA/SendInput/CallNextHookEx/GetAsyncKeyState）+ KERNEL32 纯 CRT 集**（本轮导入表全量 dump）——无 BCrypt/Crypt32/WTHelper/无映像哈希 API。
3. DLL 里唯一的"检查"是标准 MSVC 缓解：/GS cookie 初始化 FUN_180001f14（cookie @0x180019040，缺省 0x2B992DDFA232，dll-scan.txt:1129-1130）与 fastfail/Watson（FUN_18000233c / FUN_180006818，section-1-hooks.md:94-109 已定性为纯 CRT）。
4. **EXE 侧校验簇不覆盖 DLL**：哈希自检函数 14005c420 / 1401c1410 / 1401c8c60 / 1401c6160 的引用仅来自 .pdata/.data 与 FUN_1400670d0 的 `CMP dword ptr [RCX+0xbc04]`（protector-refs.txt:457-466），作用域为 EXE 自身状态/范围（audit/section-0-4-5 的 FNV-1a "H13" 与完整性计数比对 FUN_140283430 亦然）；EXE 全文除导入名外不存在 "LockDownBrowser.dll" 路径串（本轮全文搜索），不存在读取 DLL 文件/映像做哈希的证据。
5. **驱动侧校验不含 DLL**：CodeIntegrity::validateSignature（drv4-FUN_1400038ac.json）做的是浏览器 EXE 映像的 "Respondus, Inc. / DigiCert Trusted G4" 签名链硬校验；ImageMonitor（drv-FUN_140006aa0.json）只缓存浏览器进程**模块路径**并经 onMessage 0x06/0x08 上报（drv5-onmsg.json）；**驱动字符串集中 "LockDownBrowser.dll" 零命中**（本轮 grep drv3-strings.json / drv5-strings.json），亦无任何 DLL 内容哈希逻辑。
6. **残余不确定性**：WinWin/mfrt 虚拟化体内部理论上可藏一个未知的 DLL 校验 **[不确定，静态不可审计]**。间接反证：经典 WH_MOUSE/WH_SHELL 钩子模型本来就把本 DLL 注入全桌面 GUI 进程（各进程加载基址/页内容受 ASLR 与宿主影响），厂商若做 DLL 字节级校验会破坏自家注入模型——未见任何此类设计。

---

## D. 三种中和方案可行性对比与推荐

> 前提事实（上文已证）：EXE→DLL 接口收敛在 2 个 IAT 槽（0x140b1a930 / 0x140b1a938）；DLL 侧所有安装动作收敛在 1 个 IAT 槽（**SetWindowsHookExA @ VA 0x18000f260**，6 个调用点：0x1800010a5（键盘重装）、0x1800011b1（键盘）、0x1800011d4（Shell）、0x1800011fb（鼠标严格档）、0x180001229（鼠标宽松档）、0x18000137d（鼠标重装））；卸载/状态查询/放行（UnhookWindowsHookEx @0x18000f258、SendInput @0x18000f268、CallNextHookEx @0x18000f270）与安装解耦。CFG 不构成障碍：EXE LoadConfig size=0（本轮解析）、DLL 钩子调用点全部是裸 `CALL qword ptr [mem]`，无 __guard_dispatch_icall 包装。

### 方案 1 — EXE 侧 flags 位清零（纯状态字节数据写）

- **要写的地址**：`*(byte*)(DAT_140cfef90+0x459)=0`、`*(byte*)(DAT_140cfef90+0x45a)=0`（可顺带 +0x45b/+0x45c=0），并把 `*(dword*)(DAT_140cfef90+0x460)` 保持非零（持续驻留写或时序把握）。
- **能压住什么**：启动重武装门（B3-#2，要求 +0x459/+0x45a 之一非零）失效；0x41b 投递门（FUN_14006c770 要求 +0x460==0）失效；副作用：HelpCenter 路径（B3-#3）会因 +0x460≠0 触发一次 FUN_14023cdb0(0) 卸载——正中下怀。
- **压不住什么（致命）**：(i) 若补丁晚于首次安装，已装钩子无卸载事件不消失；(ii) **B4 的 VM 总装路径完全不受这些字节约束保证**（0x40 基值是立即数，VM 的 flags 源不可见）；(iii) 需要驻留写者与 EXE 的重写竞速（启动/导航时 EXE 会重算这些字节）；(iv) +0x460 是多消费者状态位，长期强写非零可能扰动其它逻辑。
- **状态查询会不会说谎**：不会（EXE 不导入查询导出）。**卸载清理**：不受影响（卸载走 UnhookWindowsHookEx，未动）。
- **结论：只能"降档"（回默认 0x40 → DLL 默认档 FUN_1800018e0 反而最严），不能"免装"。不推荐作为独立方案。**

### 方案 2 — 改写 SetWindowsHookExA 指向良性函数（推荐主案）

**2a. 运行期 · DLL 侧 IAT 槽重定向（首选动作）**

- **确切地址**：浏览器进程内 `DLL基址 + 0xf260`（VA 0x18000f260，DLL .rdata 内的 SetWindowsHookExA IAT 槽，文件态内容 = 提示/名 RVA 0x184e8，加载后被 loader 覆写为 USER32!SetWindowsHookExA）。
- **写什么**：8 字节 = `DLL基址 + 0x29cd`。0x1800029cd 处字节 `33 c0 c3`（本轮验证，文件 0x1dcd）= `xor eax,eax; ret`。调用后 RAX=0 ⇒ 各 HHOOK 槽得 NULL ⇒ 状态查询如实报"未装"，CLDBDoSomeOtherStuff 返回 0。
- **为什么覆盖一切**：6 个安装调用点全走这一槽；无论 EXE 五个调用点还是 B4 的 VM 路径、无论 flags 是 0x40 还是 0x240，全部落空。**不动 Unhook/SendInput/CallNextHookEx** ⇒ 卸载路径完好、Win 键释放合成（DAT_180019ad8 路径）完好、退出清理不卡。
- **副作用**：(i) 补丁落地前已装的钩子保留到下一次卸载/重装循环——可用外部 `SendMessage(主窗口, 0x111, 0x41b, 0)` 触发 WndProc case 0x41b → FUN_14023cdb0(0) → CLDBDoSomeOtherStuff 先 Unhook 再(失败地)重装，键盘钩子即净除（鼠标/Shell 槽则等 VM 下一次卸载类调用）；(ii) DLL 出厂槽默认 1,1,1 ⇒ 首轮 Unhook(1) 失败——与原版行为一致（返回值被忽略）；(iii) 时机：需在 WinMain 到达 0x14018f435（VM 总装）之前落地；轮询模块列表取 DLL 基址即可（同用户 OpenProcess+WriteProcessMemory，.rdata 只读页由 NtWriteVirtualMemory 内部处理）。
- **状态查询会不会说谎**：不会——这是三案里唯一"查询=真值"的。**重装会不会回来**：不会（重装调用照样发生，但安装本身永远失败）。**卸载清理**：完好。

**2b. 文件级 · 改 DLL 导入名（持久变体，无需注入）**

- **确切地址/字节**：DLL 文件偏移 **0x172e8**：`a0 03 | 53 65 74 57 69 6e 64 6f 77 73 48 6f 6f 6b 45 78 41 00`（hint 0x03a0 + "SetWindowsHookExA\0"，本轮验证）。替换为 `a0 03 | 49 73 49 63 6f 6e 69 63 00 00 00 00 00 00 00 00 00 00`（"IsIconic\0" + 零填充，长度 ≤ 原 18 字节）。加载器将槽绑定为 USER32!IsIconic（BOOL 快返回）⇒ 与 2a 等效且每次开机自生效。
- **代价**：DLL 文件哈希改变 ⇒ Authenticode 失效——但按 C 节证据，**无任何组件验证该签名**（驱动不验、EXE 不哈希、用户态 loader 不强制）；Program Files 需管理员写权；LockDownUpdater/LdbRst12 的"全量安装"修复动作会还原文件（需重打或拦截更新器）。

**2c. 运行期 · EXE 侧双 IAT 槽重定向（等效备选）**

- **确切地址**：EXE 进程内 `EXE基址+0xb1a930` 与 `EXE基址+0xb1a938` → 均写 `EXE基址+0x7dc1`（0x140007dc1 处字节 `33 c0 c3`，本轮验证；备选 0x14000807c 同字节）。两槽都写——只写 938 会被 VM 的 930 路径绕过。
- **副作用**：卸载路径也被中和（CLDBDoSomeOtherStuff(0) 不再真的 Unhook）⇒ **必须在首次安装前落地**，否则已装钩子无法经 EXE 清除（需要配合一次方案 3 式外部拔钩）；"Status %d = %d" 日志恒 0（仅日志面）。

### 方案 3 — 外部 UnhookWindowsHookEx + .cldb 槽清零 + 重装抑制（否决）

- **步骤与地址**：枚举浏览器进程模块取 DLL 基址 B；ReadProcessMemory 读 `B+0x1c000/0x1c008/0x1c010` 三句柄；`DuplicateHandle(浏览器进程, HHOOK, 自身, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)` 后 `UnhookWindowsHookEx(dup)`（跨进程拔钩的合法姿势）；WriteProcessMemory 清零三槽使 CLDBDoSomeOtherStuffs 如实报"未装"。
- **否决理由**：
  1. **重装竞速永不停**：每个考试页导航（FUN_14006c770 → PostMessage 0x41b/1）、每次启动环境构建（FUN_14022b1b0）、以及 B4 的 VM 路径都会再装 ⇒ 必须驻留看门狗无限对垒，且每次重武装还会重跑 RegisterRawInputDevices（RIDEV_REMOVE 对）。
  2. **0x2000 双装泄漏钩子拔不掉**：若 VM 以 flags&0x2000 调过 CLDBDoSomeStuff，严格鼠标钩子句柄只存在于第一次 SetWindowsHookExA 的返回值里、被第二次覆盖（0x1800011e1-0x180001239 字节序列，dll-scan.txt:578-596）——.cldb 槽里根本没有它，方案 3 无从下手；只有方案 2 在首装前拦截才能避免其诞生。
  3. .cldb 无锁：外部清零与 DLL 读改写竞态（section-1-hooks.md:122 已判竞态缺陷）。
  4. LL 键盘钩子本就有 LowLevelHooksTimeout 静默摘除与线程泵依赖问题（section-1-hooks.md:149）——方案 3 的"在位态"天然不稳。
- **它有而方案 2 没有的唯一价值**：不动任何代码/指针的"最保守"外观，且 `SendMessage(hwnd,0x111,0x41b,0)` 这一 **WM_COMMAND 0x41b 卸载欺骗原语**可作为应急单发清理手段与 2a/2c 搭配使用。

### 推荐结论

**推荐 2a（DLL 侧 IAT 槽 `B_dll+0xf260 → B_dll+0x29cd` 单点 8 字节数据写）为主案**：
- 一点覆盖全部三条钩型、全部五个 EXE 调用点与不可见的 VM 路径；
- 卸载/放行/查询链路原样保留（无"查询说谎"、无"卸载清理出问题"）；
- 不触碰任何校验面（C 节证明无人在乎 DLL 内容）。
持久化需求用 **2b**（文件 0x172e8 导入名重写）落地；仅能进 EXE 进程时用 **2c 双槽重定向**（必须早于首装）。**方案 1 只能当"档位降级器"与主案叠加；方案 3 只当应急拔钩原语。**

**实施细节清单（2a）**：
1. `OpenProcess(PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_QUERY_INFORMATION, FALSE, pid_of_LockDownBrowser.exe)`；
2. `EnumProcessModulesEx`/`GetModuleHandleExW(REMOTE)` 求 LockDownBrowser.dll 基址 B（静态导入 ⇒ 进程一起就绪就存在）；
3. 校验 B+0x1000 处特征（如 B+0x1110 处导出 CLDBDoSomeStuff 序言 `48895c2408 48896c2410 4889742418`，dll-scan.txt:530-534）防误写；
4. `WriteProcessMemory(h, B+0xf260, &gadget=(B+0x29cd), 8)`（.rdata 只读页交给内核处理；失败则先 VirtualProtectEx）；
5. 若进程已运行过考试页，补一发 `SendMessage(FindWindow主窗口, 0x111, 0x41b, 0)` 触发键盘卸载（主窗口 HWND = `*(HWND*)(*(uintptr_t*)0x140cff1e8 + 0x18)`，ASLR 下用 EXE 基址重定位）；
6. 验证：注入器外部读 B+0x1c000/08/10 应保持 0（或 1→0）；行为面：Alt+Tab / Ctrl+Esc / 右键应恢复。
**运行期可复核 B4 假设的观测法**：中和前抓一次全桌面进程模块清单——若 explorer.exe 等宿主内出现 LockDownBrowser.dll（经典 WH_MOUSE/WH_SHELL 注入副作用），即证明 VM 路径确实调用了 CLDBDoSomeStuff（三钩齐装）；若无宿主注入，则 2.1.6.03 实际只装了 WH_KEYBOARD_LL，方案 2c/2a 中只 938 槽相关路径生效，其余为无害冗余覆盖。**[不确定：需一次运行期观测收口]**

---

## E. FUN_14023cdb0 的调用时机（WM_COMMAND 0x41b）与抑制

1. **WndProc 分派（字节级）**：主窗口过程 FUN_140190cb0，`param_2==0x111`（WM_COMMAND），`uVar15 = wParam & 0xffff`；**case 0x41b**（exe-scan.txt:819-820 反编译；指令 `1401916fc 85db TEST RBX,RBX / 1401916ff 400f95c7 SETNZ DIL / 140191703 8bcf MOV ECX,EDI / 140191705 CALL 0x14023cdb0`，exe-scan.txt:2331-2342 上下文）—— **lParam≠0 ⇒ 武装；lParam==0 ⇒ 卸载**。随后 CMOVZ 选日志串："Re-enabled keyboard hook"（0x140b3a588）/"Disabled keyboard hook"（0x140b3a5a8，本轮 .rdata 读取，EXE 串表仅此二钩子串——ldb-exe-strings.txt:8917-8918，无任何鼠标/Shell 钩子串）。
2. **0x41b 的唯一生产者**：FUN_14006c770（CEF 导航观察者）@ **0x14006d083**：`PostMessageW(*(HWND*)(DAT_140cff1e8+0x18), 0x111, 0x41b, 1)`（exe-scan2.txt:1793；全 .text 标量扫描 0x41b 仅此一处非算术命中，exe-scan2.txt:2347-2350）。投递条件（exe-scan2.txt:1779-1793）：
   - `[cfef80+0x480]==0x51`，且
   - URL 含 `"rldbkh=1"`（考试启动链接参数）**或**（`[cfef80+0x12dc]==0x37` 且 URL 含 `"/testDelivery/launchExam"`，该分支先写 `[cfef90+0x467e1]=0`），且
   - `[cfef90+0x460]==0`。
   即**每次进入考试投递页导航都会重武装一次键盘钩子**；没有 lParam=0 的投递者——WM_COMMAND 通道只会"装"，"卸"只来自 B3-#3/4/5 的直接调用。
3. **抑制方法（按优先序）**：
   - **IAT 断**（方案 2c）：0x41b case 照常执行、日志照常打印，但安装落空——对所有五个调用点一劳永逸；
   - **门控断**（方案 1）：保持 `[cfef90+0x460]≠0` ⇒ 0x41b 不再投递；配合清零 +0x459/+0x45a 关掉启动重武装（B3-#2 门）——但 VM 路径不在保证内；
   - **反向欺骗**：外部 `SendMessage(主窗口, 0x111, 0x41b, 0)` 借同一 case 触发一次卸载——可做临时抑制/清理原语（会被下一次导航投递反转）；
   - 注意：改 WndProc case 本身（0x140191703 `8b cf` → `33 c9`，2 字节）属于**代码写**，超出任务"数据写"约束，且仍留 B3-#2/#4/#5 四处不设防——不取。

---

## 附：关键地址速查表（全部经本轮字节验证）

| 目标 | 地址 |
|---|---|
| DLL 导出 | CLDBDoSomeOtherStuff 0x180001000 / CLDBDoSomeOtherStuffs 0x1800010e0 / CLDBDoSomeStuff 0x180001110 / CLDBDoYetMoreStuff 0x180001330 |
| DLL 过滤器 | 13a0 / 14a0 / 16f0 / 17c0 / 18e0（键盘），a30 / ad0 / 19e0（鼠标），b80（Shell） |
| DLL DllMain | 0x180001bb0（存 hMod → DAT_180019ad0） |
| DLL 钩槽 .cldb | 0x18001c000(键盘)/0x1c008(鼠标)/0x1c010(Shell)；文件默认 1,1,1 |
| DLL IAT | UnhookWindowsHookEx 0x18000f258 / **SetWindowsHookExA 0x18000f260** / SendInput 0x18000f268 / CallNextHookEx 0x18000f270 / GetAsyncKeyState 0x18000f278 |
| DLL .fptable | 0x18001d000（UCRT downlevel 槽表，[0]=AreFileApisANSI [3]=FlsGetValue2 [18]=LCMapStringEx [20]=LocaleNameToLCID [26]=AppPolicyGetProcessTerminationMethod） |
| DLL 中和 gadget | 0x1800029cd（`33 c0 c3`） |
| DLL 文件导入名补丁点 | file offset 0x172e8（"SetWindowsHookExA\0"，hint 0x03a0） |
| EXE IAT（→DLL） | CLDBDoSomeStuff 0x140b1a930 / CLDBDoSomeOtherStuff 0x140b1a938（唯一调用点 0x14023d182） |
| EXE 状态 | [cfef90+0x459/0x45a/0x45b/0x45c]（档位与镜像）、[cfef90+0x460]（会话门）、[cfef80+0x480/0x12dc]（页面/子状态） |
| EXE WM_COMMAND 0x41b | WndProc case @0x140191705；投递者 @0x14006d083（FUN_14006c770） |
| EXE 重武装入口 | FUN_14023cdb0 @0x14023cdb0（五调用点见 B3） |
| EXE 中和 gadget | 0x140007dc1（`33 c0 c3`，备选 0x14000807c） |
| EXE .fptable/.mfrt | 0x144f7c000 / 0x140d46000（WinWin 虚拟化区，勿动） |
