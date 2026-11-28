# LockDownBrowser.exe 2.1.6.03 — 入口/调用点补丁测绘（text-patch-map）

- 对象：`C:\Program Files\Respondus\LockDown Browser\LockDownBrowser.exe`
- SHA256：`635ea16e065539f2169121c8666be4095d7c7ab1eeeaad5e21ba73a84aab0582`（实测一致）
- 静态映像基址 `0x140000000`；PE 节：`.text` RVA 0x1000/文件 0x400（0xb18668 字节）、`.rdata` 0xb1a000/0xb18c00、`.data` 0xcc1000/0xcbf400（原始仅 0x38c00，其余为零初始化虚拟尾）、`.pdata` 0xd07000/0xcf8000、`.mfrt` 0xd46000（几乎全虚拟）、`.rsrc` 0x4f7d000。
- **文件偏移换算（.text）**：`fileoff = RVA − 0xC00`。所有字节均由 pefile 直读原始文件验证；调用点真伪经 Ghidra 12.1.4（工程 `LDExe.gpr`，25496 函数全量分析）引用管理器交叉验证；Ghidra 无指令定义的混淆区命中另以 capstone 对齐反汇编验证（≥15 处抽样全部为真实调用指令）。
- 记法：VA = `0x140000000` + RVA。`IN Hx` 表示该字节落在第 13 节受检区间内（patch 会触发自检）；`外 Hx+0xNNNN` 表示到最近受检区间边界的距离。

> 这是较早的静态测绘。文中的“安全”只相对于本节列出的哈希区间；后续运行期工作又定位到分布更广的守卫网络。当前 FullBypass 因此不采用 `.text` 补丁路线，详见 [guard-network.md](guard-network.md)。

---

## 1) FUN_140182c00 — 中央检查失败处置器（混淆体）

- 入口：VA 0x140182c00，RVA 0x182c00，文件偏移 **0x182000**，节 .text。Ghidra 体分段（首段 [0x182c00,0x182c17)，混淆体分片延续至 ~0x1865xx）。
- **入口前 16 字节**（0x182bf0–0x182bff，文件 0x181ff0）：`5f 5e 5d c3 cc cc cc cc cc cc cc cc cc cc cc cc`（`pop rdi; pop rsi; pop rbp; ret` + int3 填充 → 边界干净）。
- **入口首 16 字节**：`40 53 55 57 41 56 41 57 48 83 ec 30 4c 63 fa 4c`（push rbx/rbp/rdi/r14/r15; sub rsp,0x30; movsxd r15,edx）。

### E8/E9 相对调用扫描结果（全 .text 字节级）

raw 扫描共命中 **90 个** `E8 rel32`（无 E9）全部指向 0x140182c00。其中 **53 个**为 Ghidra 指令级确认的真实 CALL（与 `_manifest.tsv` 调用者清单完全一致）；其余 **37 个**位于 Ghidra 无指令定义的混淆体内——对其中 15 个做 capstone 对齐反汇编验证均为真实调用指令（`mov edx,码; mov rcx,[rip]; call 0x140182c00; nop` 一致模式，随机字节命中特定目标的概率≈2^-32，37 个全部按真实调用处理）。审计报告中的“47 个调用者”是早期反编译批次的快照计数；当前 manifest 为 53，字节级实况为 90。

| # | 调用点 RVA | 文件偏移 | 调用指令字节 | 确认 | 所属函数（Ghidra/.pdata） | 距受检区间 | 备注 |
|---|---|---|---|---|---|---|---|
| 1 | 0x4e95c | 0x4dd5c | `e8 9f 42 13 00` | Ghidra | FUN_14004e4c0@14004e4c0 | 外 H2+0xd88 |  |
| 2 | 0x4ec47 | 0x4e047 | `e8 b4 3f 13 00` | Ghidra | FUN_14004e4c0@14004e4c0 | 外 H2+0xa9d |  |
| 3 | 0x50ce9 | 0x500e9 | `e8 12 1f 13 00` | 混淆区 | pdata[0x4ffb0,0x50d66) | IN H2 | edx=0x22 (环境判定失败码) |
| 4 | 0x51ad0 | 0x50ed0 | `e8 2b 11 13 00` | Ghidra | FUN_140050d70@140050d70 | IN H2 | edx=9 (密码页失败码, FUN_140050d70:340-344) |
| 5 | 0x6156c | 0x6096c | `e8 8f 16 12 00` | 混淆区 | pdata[0x602e0,0x617d9) | 外 H2+0x6688 | edx=0x23 |
| 6 | 0x6170a | 0x60b0a | `e8 f1 14 12 00` | 混淆区 | pdata[0x602e0,0x617d9) | 外 H2+0x6826 |  |
| 7 | 0x66188 | 0x65588 | `e8 73 ca 11 00` | Ghidra | FUN_140065fe0@140065fe0 | 外 H2+0xb2a4 |  |
| 8 | 0x6770b | 0x66b0b | `e8 f0 b4 11 00` | Ghidra | FUN_1400670d0@1400670d0 | 外 H2+0xc827 |  |
| 9 | 0x67bc1 | 0x66fc1 | `e8 3a b0 11 00` | Ghidra | FUN_1400670d0@1400670d0 | 外 H2+0xccdd |  |
| 10 | 0x680c5 | 0x674c5 | `e8 36 ab 11 00` | Ghidra | FUN_1400670d0@1400670d0 | 外 H2+0xd1e1 |  |
| 11 | 0x68b8e | 0x67f8e | `e8 6d a0 11 00` | Ghidra | FUN_1400670d0@1400670d0 | 外 H2+0xdcaa |  |
| 12 | 0x7a691 | 0x79a91 | `e8 6a 85 10 00` | Ghidra | FUN_14007a2b0@14007a2b0 | 外 H2+0x1f7ad |  |
| 13 | 0x7ac88 | 0x7a088 | `e8 73 7f 10 00` | Ghidra | FUN_14007ab00@14007ab00 | 外 H2+0x1fda4 |  |
| 14 | 0x7b0ac | 0x7a4ac | `e8 4f 7b 10 00` | Ghidra | FUN_14007ab00@14007ab00 | 外 H2+0x201c8 |  |
| 15 | 0x7baa6 | 0x7aea6 | `e8 55 71 10 00` | Ghidra | FUN_14007ab00@14007ab00 | 外 H2+0x20bc2 |  |
| 16 | 0x7d2ae | 0x7c6ae | `e8 4d 59 10 00` | 混淆区 | pdata[0x7c270,0x7d7bc) | 外 H2+0x223ca | edx=0x43 |
| 17 | 0x7d656 | 0x7ca56 | `e8 a5 55 10 00` | 混淆区 | pdata[0x7c270,0x7d7bc) | 外 H2+0x22772 |  |
| 18 | 0x82762 | 0x81b62 | `e8 99 04 10 00` | 混淆区 | pdata[0x82040,0x82c3b) | 外 H2+0x2787e | edx=0xffffffff (录制完成解锁路径) |
| 19 | 0x147f72 | 0x147372 | `e8 89 ac 03 00` | 混淆区 | pdata[0x146ee0,0x148354) | 外 H5+0x17062 | edx=0xffffffff |
| 20 | 0x147fb0 | 0x1473b0 | `e8 4b ac 03 00` | 混淆区 | pdata[0x146ee0,0x148354) | 外 H5+0x17024 |  |
| 21 | 0x148120 | 0x147520 | `e8 db aa 03 00` | 混淆区 | pdata[0x146ee0,0x148354) | 外 H5+0x16eb4 |  |
| 22 | 0x1482df | 0x1476df | `e8 1c a9 03 00` | 混淆区 | pdata[0x146ee0,0x148354) | 外 H5+0x16cf5 |  |
| 23 | 0x149c27 | 0x149027 | `e8 d4 8f 03 00` | 混淆区 | pdata[0x149070,0x149e48) | 外 H5+0x153ad |  |
| 24 | 0x149dc2 | 0x1491c2 | `e8 39 8e 03 00` | 混淆区 | pdata[0x149070,0x149e48) | 外 H5+0x15212 |  |
| 25 | 0x16411b | 0x16351b | `e8 e0 ea 01 00` | 混淆区 | pdata[0x163400,0x1644b2) | 外 H5+0x19e3 | edx=0xffffffff |
| 26 | 0x16b740 | 0x16ab40 | `e8 bb 74 01 00` | 混淆区 | pdata[0x16a740,0x16b880) | 外 H5+0x9008 | edx=0xffffffff |
| 27 | 0x16d773 | 0x16cb73 | `e8 88 54 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xb03b |  |
| 28 | 0x16d79a | 0x16cb9a | `e8 61 54 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xb062 |  |
| 29 | 0x16d7c6 | 0x16cbc6 | `e8 35 54 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xb08e |  |
| 30 | 0x16d7f1 | 0x16cbf1 | `e8 0a 54 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xb0b9 |  |
| 31 | 0x16d933 | 0x16cd33 | `e8 c8 52 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xb1fb |  |
| 32 | 0x16d9c2 | 0x16cdc2 | `e8 39 52 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xb28a |  |
| 33 | 0x16e781 | 0x16db81 | `e8 7a 44 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xc049 |  |
| 34 | 0x16ea06 | 0x16de06 | `e8 f5 41 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xc2ce |  |
| 35 | 0x16ee1e | 0x16e21e | `e8 dd 3d 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xc6e6 |  |
| 36 | 0x16ef05 | 0x16e305 | `e8 f6 3c 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xc7cd |  |
| 37 | 0x16f0de | 0x16e4de | `e8 1d 3b 01 00` | Ghidra | FUN_14016d200@14016d200 | 外 H5+0xc9a6 |  |
| 38 | 0x172f83 | 0x172383 | `e8 78 fc 00 00` | 混淆区 | pdata[0x1721b0,0x172f99) | 外 H3+0xcffd | edx=[app+0x238] |
| 39 | 0x17a7ac | 0x179bac | `e8 4f 84 00 00` | 混淆区 | pdata[0x179ac0,0x17aaa2) | 外 H3+0x57d4 |  |
| 40 | 0x17dc7f | 0x17d07f | `e8 7c 4f 00 00` | 混淆区 | pdata[0x17d340,0x17dcae) | 外 H3+0x2301 |  |
| 41 | 0x191283 | 0x190683 | `e8 78 19 ff ff` | Ghidra | FUN_140190cb0@140190cb0 | 外 H3+0x11203 |  |
| 42 | 0x1915f5 | 0x1909f5 | `e8 06 16 ff ff` | Ghidra | FUN_140190cb0@140190cb0 | 外 H3+0x11575 |  |
| 43 | 0x1b2561 | 0x1b1961 | `e8 9a 06 fd ff` | Ghidra | FUN_1401b1a10@1401b1a10 | 外 H3+0x324e1 |  |
| 44 | 0x1b5d36 | 0x1b5136 | `e8 c5 ce fc ff` | Ghidra | FUN_1401b5570@1401b5570 | 外 H3+0x35cb6 |  |
| 45 | 0x1bd175 | 0x1bc575 | `e8 86 5a fc ff` | 混淆区 | pdata[0x1bc700,0x1bd375) | 外 H3+0x3d0f5 | edx=0x25 |
| 46 | 0x1bd267 | 0x1bc667 | `e8 94 59 fc ff` | 混淆区 | pdata[0x1bc700,0x1bd375) | 外 H3+0x3d1e7 |  |
| 47 | 0x1c1f50 | 0x1c1350 | `e8 ab 0c fc ff` | 混淆区 | pdata[0x1c1410,0x1c1ff5) | 外 H3+0x41ed0 | edx=0x52/0x35 ([app+0x524]==0x1f4 分支) |
| 48 | 0x1c5d94 | 0x1c5194 | `e8 67 ce fb ff` | Ghidra | FUN_1401c5c40@1401c5c40 | 外 H3+0x45d14 |  |
| 49 | 0x1c6024 | 0x1c5424 | `e8 d7 cb fb ff` | Ghidra | FUN_1401c5ed0@1401c5ed0 | 外 H3+0x45fa4 |  |
| 50 | 0x1c766c | 0x1c6a6c | `e8 8f b5 fb ff` | 混淆区 | pdata[0x1c6160,0x1c7b0d) | 外 H3+0x475ec |  |
| 51 | 0x1c7777 | 0x1c6b77 | `e8 84 b4 fb ff` | 混淆区 | pdata[0x1c6160,0x1c7b0d) | 外 H3+0x476f7 |  |
| 52 | 0x1c78db | 0x1c6cdb | `e8 20 b3 fb ff` | 混淆区 | pdata[0x1c6160,0x1c7b0d) | 外 H3+0x4785b |  |
| 53 | 0x1ca356 | 0x1c9756 | `e8 a5 88 fb ff` | 混淆区 | pdata[0x1c8c60,0x1ca5e6) | 外 H3+0x4a2d6 |  |
| 54 | 0x1ca594 | 0x1c9994 | `e8 67 86 fb ff` | 混淆区 | pdata[0x1c8c60,0x1ca5e6) | 外 H3+0x4a514 |  |
| 55 | 0x1ca757 | 0x1c9b57 | `e8 a4 84 fb ff` | Ghidra | FUN_1401ca5f0@1401ca5f0 | 外 H3+0x4a6d7 |  |
| 56 | 0x1ca86b | 0x1c9c6b | `e8 90 83 fb ff` | Ghidra | FUN_1401ca5f0@1401ca5f0 | 外 H3+0x4a7eb |  |
| 57 | 0x1ed2c4 | 0x1ec6c4 | `e8 37 59 f9 ff` | Ghidra | FUN_1401ed190@1401ed190 | 外 H3+0x6d244 |  |
| 58 | 0x1ed3da | 0x1ec7da | `e8 21 58 f9 ff` | Ghidra | FUN_1401ed190@1401ed190 | 外 H3+0x6d35a |  |
| 59 | 0x1ed6a2 | 0x1ecaa2 | `e8 59 55 f9 ff` | Ghidra | FUN_1401ed190@1401ed190 | 外 H3+0x6d622 |  |
| 60 | 0x1ed90b | 0x1ecd0b | `e8 f0 52 f9 ff` | Ghidra | FUN_1401ed840@1401ed840 | 外 H3+0x6d88b |  |
| 61 | 0x1eda96 | 0x1ece96 | `e8 65 51 f9 ff` | Ghidra | FUN_1401ed840@1401ed840 | 外 H3+0x6da16 |  |
| 62 | 0x1edda9 | 0x1ed1a9 | `e8 52 4e f9 ff` | Ghidra | FUN_1401edce0@1401edce0 | 外 H3+0x6dd29 |  |
| 63 | 0x1f2976 | 0x1f1d76 | `e8 85 02 f9 ff` | 混淆区 | pdata[0x1f1550,0x1f2fa9) | 外 H3+0x728f6 |  |
| 64 | 0x1f2a98 | 0x1f1e98 | `e8 63 01 f9 ff` | 混淆区 | pdata[0x1f1550,0x1f2fa9) | 外 H3+0x72a18 |  |
| 65 | 0x1f33d9 | 0x1f27d9 | `e8 22 f8 f8 ff` | Ghidra | FUN_1401f2ff0@1401f2ff0 | 外 H3+0x73359 |  |
| 66 | 0x1f35a1 | 0x1f29a1 | `e8 5a f6 f8 ff` | Ghidra | FUN_1401f2ff0@1401f2ff0 | 外 H3+0x73521 |  |
| 67 | 0x1f37f3 | 0x1f2bf3 | `e8 08 f4 f8 ff` | Ghidra | FUN_1401f2ff0@1401f2ff0 | 外 H3+0x73773 |  |
| 68 | 0x1f48fe | 0x1f3cfe | `e8 fd e2 f8 ff` | 混淆区 | pdata[0x1f3960,0x1f4a5c) | 外 H3+0x7487e | edx=0xffffffff |
| 69 | 0x2008ca | 0x1ffcca | `e8 31 23 f8 ff` | 混淆区 | pdata[0x1ffb10,0x200cf6) | 外 H3+0x8084a | edx=0xb |
| 70 | 0x2009b6 | 0x1ffdb6 | `e8 45 22 f8 ff` | 混淆区 | pdata[0x1ffb10,0x200cf6) | 外 H3+0x80936 |  |
| 71 | 0x200bb0 | 0x1fffb0 | `e8 4b 20 f8 ff` | 混淆区 | pdata[0x1ffb10,0x200cf6) | 外 H3+0x80b30 |  |
| 72 | 0x200be6 | 0x1fffe6 | `e8 15 20 f8 ff` | 混淆区 | pdata[0x1ffb10,0x200cf6) | 外 H3+0x80b66 |  |
| 73 | 0x201bc0 | 0x200fc0 | `e8 3b 10 f8 ff` | 混淆区 | pdata[0x200e30,0x202223) | 外 H3+0x81b40 |  |
| 74 | 0x201f8a | 0x20138a | `e8 71 0c f8 ff` | 混淆区 | pdata[0x200e30,0x202223) | 外 H3+0x81f0a |  |
| 75 | 0x20317f | 0x20257f | `e8 7c fa f7 ff` | 混淆区 | pdata[0x202230,0x2032eb) | 外 H3+0x830ff |  |
| 76 | 0x2043a0 | 0x2037a0 | `e8 5b e8 f7 ff` | 混淆区 | pdata[0x2032f0,0x204513) | 外 H3+0x84320 |  |
| 77 | 0x244474 | 0x243874 | `e8 87 e7 f3 ff` | Ghidra | FUN_140243f00@140243f00 | 外 H3+0xc43f4 |  |
| 78 | 0x2545d1 | 0x2539d1 | `e8 2a e6 f2 ff` | Ghidra | FUN_140254530@140254530 | 外 H3+0xd4551 |  |
| 79 | 0x2548bb | 0x253cbb | `e8 40 e3 f2 ff` | Ghidra | FUN_1402545f0@1402545f0 | 外 H3+0xd483b |  |
| 80 | 0x25d44d | 0x25c84d | `e8 ae 57 f2 ff` | 混淆区 | pdata[0x25c7e0,0x25d51c) | 外 H3+0xdd3cd | edx=0xffffffff |
| 81 | 0x27a8b5 | 0x279cb5 | `e8 46 83 f0 ff` | Ghidra | FUN_14027a640@14027a640 | 外 H3+0xfa835 |  |
| 82 | 0x27d364 | 0x27c764 | `e8 97 58 f0 ff` | Ghidra | FUN_14027d0e0@14027d0e0 | 外 H3+0xfd2e4 |  |
| 83 | 0x280557 | 0x27f957 | `e8 a4 26 f0 ff` | Ghidra | FUN_140280470@140280470 | 外 H3+0x1004d7 |  |
| 84 | 0x28350a | 0x28290a | `e8 f1 f6 ef ff` | Ghidra | FUN_140283430@140283430 | 外 H3+0x10348a |  |
| 85 | 0x28c707 | 0x28bb07 | `e8 f4 64 ef ff` | Ghidra | FUN_14028c440@14028c440 | 外 H3+0x10c687 |  |
| 86 | 0x28c728 | 0x28bb28 | `e8 d3 64 ef ff` | Ghidra | FUN_14028c440@14028c440 | 外 H3+0x10c6a8 |  |
| 87 | 0x28ca5b | 0x28be5b | `e8 a0 61 ef ff` | Ghidra | FUN_14028c440@14028c440 | 外 H3+0x10c9db |  |
| 88 | 0x2c70f5 | 0x2c64f5 | `e8 06 bb eb ff` | Ghidra | FUN_1402c6710@1402c6710 | 外 H3+0x147075 |  |
| 89 | 0x2c7570 | 0x2c6970 | `e8 8b b6 eb ff` | Ghidra | FUN_1402c6710@1402c6710 | 外 H3+0x1474f0 |  |
| 90 | 0x2c7656 | 0x2c6a56 | `e8 a5 b5 eb ff` | Ghidra | FUN_1402c6710@1402c6710 | 外 H3+0x1475d6 |  |

> **落入受检区间：0x50ce9 与 0x51ad0 两个调用点在 H2=[0x4f6e4,0x5aee4) 内**（详见第 13/14 节）。其余 88 个均在全部受检区间之外。

---

## 2) FUN_140225cb0 — 进程关闭执行体（VMProtect）

- 入口：RVA 0x225cb0，文件偏移 **0x2250b0**；pdata 体 [0x225cb0,0x227884)（0x1bd4 字节）。
- **入口前 16 字节**（0x225ca0）：`49 8b e3 41 5f 41 5e 41 5d 41 5c 5d c3 cc cc cc`（mov rbx,r12 epilogue; pop r15/r14/r13/r12; pop rbp; ret + int3 → 边界干净）。
- **入口首 16 字节**：`48 89 5c 24 10 55 56 57 41 54 41 55 41 56 41 57`。
- E8/E9 扫描：**6 个调用点**（Ghidra 确认 4 个，2 个在混淆区 [0x2311a0,0x2328f6)）：

| 调用点 RVA | 文件偏移 | 字节 | 确认 | 所属 | 距受检区间 |
|---|---|---|---|---|---|
| 0x22cf69 | 0x22c369 | `e8 42 8d ff ff` | Ghidra | FUN_14022b1b0@14022b1b0 | 外 H3+0xacee9 |
| 0x230547 | 0x22f947 | `e8 64 57 ff ff` | Ghidra | FUN_14022dd10@14022dd10 | 外 H3+0xb04c7 |
| 0x2324b9 | 0x2318b9 | `e8 f2 37 ff ff` | 混淆区 | pdata[0x2311a0,0x2328f6) | 外 H3+0xb2439 |
| 0x232829 | 0x231c29 | `e8 82 34 ff ff` | 混淆区 | pdata[0x2311a0,0x2328f6) | 外 H3+0xb27a9 |
| 0x2443cf | 0x2437cf | `e8 dc 18 fe ff` | Ghidra | FUN_140243f00@140243f00 | 外 H3+0xc434f |
| 0x28c927 | 0x28bd27 | `e8 84 93 f9 ff` | Ghidra | FUN_14028c440@14028c440 | 外 H3+0x10c8a7 |

- 语义：启动扫描（FUN_14022b1b0）、周期复扫（FUN_14022dd10 及其邻接混淆体 0x2311a0 两处）、桌面子窗口回调（FUN_140243f00）、Close Program 对话框编排（FUN_14028c440）各自调用本执行体杀/关进程。

---

## 3) FUN_140262690 — γ 投屏查杀线程

- 入口：RVA 0x262690，文件偏移 **0x261a90**；pdata 体 [0x262690,0x263b50)（0x14c0 字节，全混淆）。
- **入口前 16 字节**（0x262680）：`49 8b 73 20 49 8b 7b 28 49 8b e3 41 5e c3 cc cc`（前函数尾部 mov r14,[r11+0x20]/[r11+0x28]; mov rsp,r11; pop r14; ret + int3 → 边界干净）。
- **入口首 16 字节**：`48 8b c4 48 89 58 08 48 89 70 10 48 89 78 18 55`。
- **E8/E9 直接调用：0 个**。唯一代码引用 = **线程启动点**：
  - `0x14022d781`（文件 0x22cb81）`4c 8d 05 08 4f 03 00` = `lea r8,[rip+0x34f08]` → 0x140262690（lpStartAddress）；随后 `33 d2` xor edx、`33 c9` xor ecx、`e8 ab bb 86 00` → **0x14022d78c**（文件 0x22cb8c）`call 0x140a9933c`。
  - 0x140a9933c 为 CRT **_beginthreadex**（内部 `call [rip+0x8146e]`→IAT 0x140b1a820=KERNEL32!CreateThread，errno 0x16=EINVAL 空入口检查，向 [rsp+0x68] 出参写 TID）。即 `_beginthreadex(NULL, 0, FUN_140262690, NULL, 0, &tid)`。
  - 位置归属：**FUN_14022b1b0**（启动环境扫描，0x22b1b0；pdata/引文双重确认）。派发门控：`cmp [rsp+0x68],esi(0)` 与 `cmp [rsp+0x6c],esi` 两计数器路径（0x14022d760/0x14022d766）。
  - 另有 .pdata RUNTIME_FUNCTION DATA 引用 0x140d0fbb0（异常表元数据，非代码）。

---

## 4) FUN_140261340 — PTC4 内存扫描

- 入口：RVA 0x261340，文件偏移 **0x260740**；pdata 体 [0x261340,0x26250e)（0x11ce 字节）。
- **入口前 16 字节**（0x261330）：`00 00 49 8b 5b 10 49 8b 73 18 49 8b e3 5f c3 cc`（pop 序列 + ret + int3 → 边界干净）。
- **入口首 16 字节**：`48 89 5c 24 08 48 89 74 24 10 48 89 7c 24 18 55`。
- **E8/E9 直接调用：0 个**；数据引用：唯一代码引用 = 线程派发（与 γ 同型）：
  - `0x140236435`（文件 0x235835）`4c 8d 05 04 af 02 00` = `lea r8,[rip+0x2af04]` → 0x140261340；随后 `xor edx,edx; mov [rsp+0x20],0; xor ecx,ecx;` `0x140236448`（文件 0x235848）`e8 ef 2e 86 00` = `call 0x140a9933c`（_beginthreadex(NULL,0,FUN_140261340,NULL,0,&tid)）。
  - 位置归属：pdata **[0x235580, 0x23645e) = FUN_140235580**（周期屏幕/显示校验链处置函数，混淆体）；派发前有节流计数对：`mov eax,[app+0xef80]; cmp [app+0xef84],eax; jl skip; inc [app+0xef80]`（0x140236408–0x14023641f）。
  - .pdata DATA 引用 0x140d0fb98（异常表元数据）。

---

## 5) FUN_1402538b0 — β 击杀收敛点

- 入口：RVA 0x2538b0，文件偏移 **0x252cb0**；pdata 体 [0x2538b0,0x2544be)（0xc0e 字节，混淆）。
- **入口前 16 字节**（0x2538a0）：`5e 5d 5b c3 cc cc cc cc cc cc cc cc cc cc cc cc`（pop rsi/rbp/rbx; ret + int3 填充 → 边界干净）。
- **入口首 16 字节**：`89 54 24 10 48 89 4c 24 08 53 55 56 57 41 54 41`。
- E8 扫描：**4 个调用点，全部在 FUN_140245530**（EnumWindows 周期窗口执法回调）：

| 调用点 RVA | 文件偏移 | 字节 | 语义 | 距受检区间 |
|---|---|---|---|---|
| 0x245cef | 0x2450ef | `e8 bc db 00 00` | XLMAIN/OpusApp(Office) 隐藏+击杀 | 外 H3+0xc5c6f |
| 0x245e28 | 0x245228 | `e8 83 da 00 00` | AutoHotkeyGUI "killing in timer kill" | 外 H3+0xc5da8 |
| 0x246084 | 0x245484 | `e8 27 d8 00 00` | "Print" 标题击杀 | 外 H3+0xc6004 |
| 0x2460ed | 0x2454ed | `e8 be d7 00 00` | "Wireless display toolbar"（MiraCast）击杀 | 外 H3+0xc606d |

---

## 6) FUN_140265d60 / FUN_140265c50 — 窗口枚举/进程扫描链

- **FUN_140265d60**：RVA 0x265d60，文件偏移 **0x265160**；pdata 体 [0x265d60,0x265ea6)（0x146 字节，非混淆）。
  - 入口前 16 字节（0x265d50）：`5b c3 ff 15 38 4a 8b 00 48 83 c4 20 5b c3 cc cc`（pop rbx; ret; call [0x140b1a790]=GetLastError; add rsp,0x20; pop rbx; ret; int3 → 前函数尾，边界干净）。
  - 入口首 16 字节：`40 53 48 83 ec 40 48 8b 05 7b 94 a9 00 48 8b d9 83`。
  - 看门狗调用点：**0x1402c757c**（文件 0x2c697c）字节 `e8 df e7 f9 ff`（FUN_1402c6710 内，每 tick）。
- **FUN_140265c50**：RVA 0x265c50，文件偏移 **0x265050**；pdata 体 [0x265c50,0x265cca)（0x7a 字节）。
  - 入口前 16 字节（0x265c40）：`40 41 5f 5e 5b c3 cc cc cc cc cc cc cc cc cc cc`（pop r15/rsi/rbx; ret + int3 → 边界干净）。
  - 入口首 16 字节：`48 89 5c 24 08 57 48 83 ec 20 48 83 b9 60 6b 04`。
  - 看门狗调用点：**0x1402c7356**（文件 0x2c6756）字节 `e8 f5 e8 f9 ff`（FUN_1402c6710 内，每 0x17/0x2d 拍 → FUN_14022dd10 周期复扫）。
  - 两函数在 Ghidra 各另有 .pdata DATA 引用（0x140d0fc4c / 0x140d0fc34，异常表元数据）。

---

## 7) FUN_14025ad10 — SetWindowDisplayAffinity 包装

- 入口：RVA 0x25ad10，文件偏移 **0x25a110**；pdata 体 [0x25ad10,0x25bad7)（0xdc7 字节，部分混淆）。
- **入口前 16 字节**（0x25ad00）：`cf aa 25 00 cf aa 25 00 cc cc cc cc cc cc cc cc`（前函数数据尾巴 + int3 填充 → 边界干净）。
- **入口首 16 字节**：`48 89 4c 24 08 55 53 56 57 41 54 41 55 41 56 41`。
- E8 扫描：**8 个调用点**（edx 即 affinity 值）：

| 调用点 RVA | 文件偏移 | 字节 | 确认 | 所属 | edx（affinity） | 距受检区间 |
|---|---|---|---|---|---|---|
| 0x16e03e | 0x16d43e | `e8 cd cc 0e 00` | Ghidra | FUN_14016d200@14016d200 | edx=1 (WDA_MONITOR) | 外 H5+0xb906 |
| 0x185ae7 | 0x184ee7 | `e8 24 52 0d 00` | 混淆区 | pdata[0x184c70,0x185f9f) | 待确认 | 外 H3+0x5a67 |
| 0x189948 | 0x188d48 | `e8 c3 13 0d 00` | 混淆区 | pdata[0x188ae0,0x189bf3) | 待确认 | 外 H3+0x98c8 |
| 0x18ca31 | 0x18be31 | `e8 da e2 0c 00` | Ghidra | FUN_14018c260@14018c260 | edx=[app+0x606] 闩值 | 外 H3+0xc9b1 |
| 0x1ca26b | 0x1c966b | `e8 a0 0a 09 00` | 混淆区 | pdata[0x1c8c60,0x1ca5e6) | edx=0 (WDA_NONE 摘除) | 外 H3+0x4a1eb |
| 0x238e7a | 0x23827a | `e8 91 1e 02 00` | 混淆区 | pdata[0x2377d0,0x2390e6) | edx=1 ([app+0x6c54]==0 门控) | 外 H3+0xb8dfa |
| 0x238faa | 0x2383aa | `e8 61 1d 02 00` | 混淆区 | pdata[0x2377d0,0x2390e6) | edx=1 | 外 H3+0xb8f2a |
| 0x242faf | 0x2423af | `e8 5c 7d 01 00` | 混淆区 | pdata[0x2424c0,0x242ff7) | 待确认 | 外 H3+0xc2f2f |

- **谁传 WDA_MONITOR=1**：0x16e03e（FUN_14016d200 启动主循环，`mov dl,1`@0x16e035 且先置 [app+0x606]=1）、0x185ae7/0x189948（混淆区，`mov dl,1`，0x189948 以 [app+0x606]≠0 为门）、0x238e7a/0x238faa（FUN_1402377d0 周期 PTC4 检查内，`mov dl,1`）。0x18ca31（FUN_14018c260）传 [app+0x606] 闩值再施加；**0x1ca26b 以 edx=0 摘除**（先清 [app+0x606]=0，位于 H3 混淆体区间内函数 [0x1c8c60,0x1ca5e6)）。0x242faf（FUN_1402424c0 混淆体）上下文不可对齐验证，按候选记。

---

## 8) FUN_1402400c0 — 注册表策略施加/撤销

- 入口：RVA 0x2400c0，文件偏移 **0x23f4c0**；Ghidra 体分片（首片 [0x2400c0,0x2400f4)）。
- **入口前 16 字节**（0x2400b0）：`41 5f 41 5e 41 5d 41 5c 5f c3 cc cc cc cc cc cc`（pop r15/r14/r13/r12/rdi; ret + int3 → 边界干净）。
- **入口首 16 字节**：`4c 8b dc 55 56 41 55 49 8d ab 78 fa ff ff 48`。
- E8 扫描：**恰好 2 个调用点，施加/撤销天然可分**：

| 侧 | 调用点 RVA | 文件偏移 | 前置参数指令 | 调用字节 | 所属函数 | 距受检区间 |
|---|---|---|---|---|---|---|
| **施加(1)** | 0x15dc90 | 0x15d090 | `b9 01 00 00 00`(mov ecx,1)@0x15dc8b | `e8 2b 24 0e 00` | FUN_14015d6f0(InitInstance) | 外 H5+0x1344 |
| **撤销(0)** | 0x1589c7 | 0x157dc7 | `33 c9`(xor ecx,ecx)@0x1589c5 | `e8 f4 76 0e 00` | FUN_140157f10(pdata[0x157f10,0x158b87)，退出清理链) | 外 H5+0x660d |

- 施加链上下文（0x15dc77 起）：`mov ecx,1; call FUN_14023edb0`（任务栏）→ `mov ecx,1; call FUN_14023d8d0` → **`mov ecx,1; call FUN_1402400c0`@0x15dc90** → `mov ecx,1; call FUN_14023b2b0`。
- 撤销链上下文（0x1589ab 起）：`call FUN_14023edb0(0)` → `FUN_14023d8d0(0)` → `FUN_140242320(0)`(wuauserv 还原) → `FUN_14023b2b0(0)` → **`FUN_1402400c0(0)`@0x1589c7** → `FUN_14023c0c0(0)`。撤销侧在 FUN_140157f10 内（Ghidra 无指令定义，capstone 对齐验证为连贯代码）。**只杀施加、保留撤销：NOP 掉 0x15d090 处 5 字节即可，撤销点 0x157dc7 不动。**
- 另有 .rdata CFG 表 DATA 引用 0x140c306ec/0x140c30750/0x140c30760（非代码）。

---

## 9) FUN_14022bd57 — α 内联 TerminateProcess 点

- 位于 **FUN_14022b1b0**（启动环境扫描）内，VA 0x14022bd57，RVA 0x22bd57，文件偏移 **0x22b157**。指令边界确认：**恰好 6 字节指令 `ff 15 63 e5 8e 00` = `call qword ptr [rip+0x8ee563]` → IAT 0x140b1a2c0 = KERNEL32!TerminateProcess**。
- 前 16 字节（0x22bd47–0x22bd56）：`ad 00 e8 32 4f 05 00 84 c0 74 0d 33 d2 48 8b cb`（call FUN_140280c80 尾部 + test al,al + jz skip + xor edx,edx + mov rcx,rbx）。
- 后 16 字节（0x22bd57–0x22bd66）：`ff 15 63 e5 8e 00 8b f8 48 8b cb ff 15 98 eb 8e 00`（call TerminateProcess; mov edi,eax; mov rcx,rbx; call [0x140b1a900]=CloseHandle）。
- 语义：`FUN_140280c80(app)`（profile 策略允许）返回真 → `TerminateProcess(hProcess, 0)`（定向自动终止，混淆名 0x646 目标；edx=0 退出码，rcx=rbx=OpenProcess 句柄）。
- 距受检区间：外 H3+0xabcd7。

---

## 10) FUN_140262510 — WinRT ClearHistory

- 入口：RVA 0x262510，文件偏移 **0x261910**；pdata 体 [0x262510,0x26268e)（0x17e 字节）。
- **入口前 16 字节**（0x262500）：`c9 45 33 c0 33 d2 33 c9 e8 13 4e 83 00 cc cc cc`（前函数尾 leave; xor r8d…; call 0x140a97320 + int3 → 边界干净）。
- **入口首 16 字节**：`48 89 5c 24 10 48 89 74 24 18 48 89 7c 24 20 41 56`。
- E8/E9：0 个。唯一引用 = 异步派发：`0x1402243ff`（文件 0x2237ff）`4c 8d 05 0a e1 03 00` = `lea r8,[rip+0x3e10a]` → 0x140262510；`lea r9,[r14+0x430]`（arglist=app+0x430）后 `0x14022440e`（文件 0x22380e）`e8 29 4f 87 00` = `call 0x140a9933c`（_beginthreadex，thrdaddr=&app[0x424]）。位置：pdata [0x223fc0,0x224c10)（混淆体 FUN_140223fc0）。另 .pdata DATA 引用 0x140d0fba4。

---

## 11) FUN_140265f70 / FUN_1402a8500 — 检查失败遥测上传链

- **FUN_140265f70**：RVA 0x265f70，文件偏移 **0x265370**；pdata 体 [0x265f70,0x26636a)。
  - 入口前 16 字节（0x265f60）：`ea 01 75 ec 41 88 12 c3 41 c6 00 00 c3 cc cc cc`（前函数尾 ret + int3 → 边界干净）。
  - 入口首 16 字节：`48 89 5c 24 18 55 56 57 48 8d ac 24 70 ed ff ff`。
  - **调用点 5 个**（E8 扫描 = Ghidra 确认，无混淆区命中）：

| 调用点 RVA | 文件偏移 | 字节 | 调用者 | 距受检区间 |
|---|---|---|---|---|
| 0x254575 | 0x253975 | `e8 f6 19 01 00` | FUN_140254530（窗口执法回调报告） | 外 H3+0xd44f5 |
| 0x25484c | 0x253c4c | `e8 1f 17 01 00` | FUN_1402545f0 | 外 H3+0xd47cc |
| 0x27a8a4 | 0x279ca4 | `e8 c7 b6 fe ff` | FUN_14027a640（第二周期环境检查失败） | 外 H3+0xfa824 |
| 0x27d353 | 0x27c753 | `e8 18 8c fe ff` | FUN_14027d0e0（watched 进程空表/失败） | 外 H3+0xfd2d3 |
| 0x280546 | 0x27f946 | `e8 25 5a fe ff` | FUN_140280470（违规名单首次上报） | 外 H3+0x1004c6 |

- **FUN_1402a8500**：RVA 0x2a8500，文件偏移 **0x2a7900**；pdata 体 [0x2a8500,0x2a85df)。
  - 入口前 16 字节（0x2a84f0）：`5f c3 cc cc cc cc cc cc cc cc cc cc cc cc cc cc`（pop rdi; ret + int3 → 边界干净）。
  - 入口首 16 字节：`48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 48`。
  - E8 扫描 **16 个命中**（Ghidra 确认 10，含 2 个 NOFUNC 内 CALL（0x12c13、0x1ab78f）；6 个混淆区候选）：

| 调用点 RVA | 文件偏移 | 字节 | 确认 | 所属 | 距受检区间 |
|---|---|---|---|---|---|
| 0x12c13 | 0x12013 | `e8 e8 58 29 00` | Ghidra | pdata[0x11cf0,0x12f64) | 外 H2+0x3cad1 |
| 0x1aa37b | 0x1a977b | `e8 80 e1 0f 00` | 混淆区 | pdata[0x1a95c0,0x1aa848) | 外 H3+0x2a2fb |
| 0x1ab495 | 0x1aa895 | `e8 66 d0 0f 00` | 混淆区 | pdata[0x1aa850,0x1ab7f9) | 外 H3+0x2b415 |
| 0x1ab78f | 0x1aab8f | `e8 6c cd 0f 00` | Ghidra | pdata[0x1aa850,0x1ab7f9) | 外 H3+0x2b70f |
| 0x1b710b | 0x1b650b | `e8 f0 13 0f 00` | 混淆区 | pdata[0x1b5f70,0x1b76a5) | 外 H3+0x3708b |
| 0x1b787c | 0x1b6c7c | `e8 7f 0c 0f 00` | Ghidra | FUN_1401b76b0@1401b76b0 | 外 H3+0x377fc |
| 0x1b954e | 0x1b894e | `e8 ad ef 0e 00` | Ghidra | FUN_1401b9390@1401b9390 | 外 H3+0x394ce |
| 0x1b979e | 0x1b8b9e | `e8 5d ed 0e 00` | Ghidra | FUN_1401b95a0@1401b95a0 | 外 H3+0x3971e |
| 0x1c21e5 | 0x1c15e5 | `e8 16 63 0e 00` | Ghidra | FUN_1401c2000@1401c2000 | 外 H3+0x42165 |
| 0x1c4618 | 0x1c3a18 | `e8 e3 3e 0e 00` | 混淆区 | pdata[0x1c3870,0x1c57ee) | 外 H3+0x44598 |
| 0x1c5161 | 0x1c4561 | `e8 9a 33 0e 00` | 混淆区 | pdata[0x1c3870,0x1c57ee) | 外 H3+0x450e1 |
| 0x1cbc96 | 0x1cb096 | `e8 65 c8 0d 00` | 混淆区 | pdata[0x1caed0,0x1cbd04) | 外 H3+0x4bc16 |
| 0x266332 | 0x265732 | `e8 c9 21 04 00` | Ghidra | FUN_140265f70@140265f70 | 外 H3+0xe62b2 |
| 0x273b87 | 0x272f87 | `e8 74 49 03 00` | Ghidra | FUN_140273940@140273940 | 外 H3+0xf3b07 |
| 0x2a4768 | 0x2a3b68 | `e8 93 3d 00 00` | Ghidra | FUN_1402a44f0@1402a44f0 | 外 H3+0x1246e8 |
| 0x2a5850 | 0x2a4c50 | `e8 ab 2c 00 00` | 混淆区 | pdata[0x2a5410,0x2a5ad5) | 外 H3+0x1257d0 |

- 语义：FUN_140265f70 组装表单经 FUN_1402a8500(code=3)→FUN_1402a8250（WinInet，TLS 弱化封装 FUN_1402ab9b0）POST 到配置服务器。

---

## 12) DAT_140cff1b8 — WM_CLOSE 魔数闸全局槽

- **RVA 0xcff1b8，节 .data，但位于原始数据尾部之外**（.data 原始仅到 RVA 0xcf9c00/文件 0xcf8000；0xcff1b8 落在零初始化虚拟尾）→ **文件中无字节可 patch**，仅运行时存在。加载时为零，运行中被下列代码写 0x67932（或清零）后 WM_CLOSE 分支放行。
- 引用全集（Ghidra xref 7 条 + 字节级扫描在 Ghidra 未映射混淆区补 3 条）：

| 引用点 RVA | 文件偏移 | 指令字节 | 类型 | 所属函数 | 语义 | 距受检区间 |
|---|---|---|---|---|---|---|
| 0x16bac0 | 0x16aec0 | `c7 05 ee 36 b9 00 32 79 06 00` | 写 0x67932 | **FUN_14016b880**（OnExitUnconditionally 无条件段，前置 `mov [rcx+0x230],1`@0x16bab6，后随 `mov [app+0x46880],1`） | **任务指定魔数写入指令** | 外 H5+0x9388 |
| 0x18e873 | 0x18dc73 | `44 89 2d 3e 09 b7 00` | 写 r13d(0) | FUN_14018e7b0（WinMain 早期清零） | 槽初始化 0 | 外 H3+0xe7f3 |
| 0x18eb27 | 0x18df27 | `c7 05 87 06 b7 00 32 79 06 00` | 写 0x67932 | FUN_14018e7b0（/restore 路径） | 恢复模式预放行 | 外 H3+0xeaa7 |
| 0x18ec5f | 0x18e05f | `c7 05 4f 05 b7 00 32 79 06 00` | 写 0x67932 | FUN_14018e7b0（/diag 路径） | 诊断模式预放行 | 外 H3+0xebdf |
| 0x18f489 | 0x18e889 | `c7 05 25 fd b6 00 32 79 06 00` | 写 0x67932 | FUN_14018e7b0（InitInstance FALSE 路径） | CefShutdown 前放行 | 外 H3+0xf409 |
| 0x294e1d | 0x29421d | `c7 05 91 a3 a6 00 32 79 06 00` | 写 0x67932 | FUN_140294dd0 | 备用退出路径放行 | 外 H3+0x114d9d |
| 0x190d59 | 0x19015f | `81 3d 55 e4 b6 00 32 79 06 00` | **读（cmp 0x67932）** | FUN_140190cb0 WM_CLOSE(0x10) 分支（`jnz 0x14019289b`=吞掉） | **魔数闸判定点** | 外 H3+0x10cd9 |
| 0x82743 | 0x81b43 | `c7 05 6b ca c7 00 32 79 06 00` | 写 0x67932 | pdata[0x82040,0x82c3b)（FUN_140082040，Monitor 录制完成处理） | vtable+0x50 返回 1 且 +0x4254 置位后放行 | 外 H2+0x2785f |
| 0x18359b | 0x18299b | `c7 05 13 bc b7 00 ef 1b 06 00` | 写 **0x61bef**（不同魔数！） | pdata[0x183284,0x183726)（FUN_140182c00 混淆体分片） | 中央处置器某路径写另一闸值 | 外 H3+0x351b |
| 0x1836ec | 0x182aec | `c7 05 c2 ba b7 00 32 79 06 00` | 写 0x67932 | pdata[0x183284,0x183726)（同上分片） | 中央处置器直接放行路径 | 外 H3+0x366c |

- 附加消费者：0x1402ac703 `81 fe 32 79 06 00`（cmp esi,0x67932）+ `0f 44 d8`（cmove）在 FUN_1402ac5f0 内——按**退出码**语义消费 0x67932（/restore 模式标记），非本槽引用。
- WM_CLOSE 分支完整门（FUN_140190cb0）：`cmp [0x140cff1d4],edi; jz 放行` → `cmp r10,[app+0x18](主窗口); jnz 放行` → `cmp [0x140cff1b8],0x67932@0x190d59; jnz 0x14019289b(吞)`。

---

## 13) 四个自校验哈希函数覆盖范围（受检区间表）

四个“表/区间”经字节 dump 确认**全部是 .text 内的代码段**（混淆体自身），即哈希对象就是这些代码窗口：

| 检查器 | 检查器 RVA/文件偏移 | 受检区间（RVA） | 长度 | 覆盖方式证据 | 调用点（何时跑） |
|---|---|---|---|---|---|
| H1 = FUN_14005c420 | 0x5c420 / 0x5b820（pdata 体 [0x5c420,0x5de09)） | **[0x6620d0, 0x6621d0)** | 0x100 | 双指针 0x1406620d0/0x1406621d0（0x14005c5ed/0x14005c5ff 装载）；4 dword/步 MurmurHash3 族（常量 0xe6546b64/0x1b873593）读循环 0x14005c6f3–0x14005c745 | raw E8 0x165ed3、0x166172（pdata[0x164f70,0x166279) 混淆自检簇，紧邻 FUN_140166280 残根；该簇由启动链 0x14015e021 与退出链 0x140190db0 触发） |
| H2 = FUN_1401c1410 | 0x1c1410 / 0x1c0810（体 [0x1c1410,0x1c1ff5)） | **[0x4f6e4, 0x5aee4)** | 0xB800 | 双指针解码自 0x18ddffd84/0x1ffe9446e（ror23/not、rol30/not）；`for(lVar4=start−end; lVar4+=4)` 全区间 dword 步进滚动哈希 h=(d+h)*0x401, h^=h>>6 | raw E8 0x1a5393（pdata[0x1a48d0,0x1a5cb1)）与 0x1ca380（**H3 混淆体自身内**） |
| H3 = FUN_1401c8c60 | 0x1c8c60 / 0x1c7c60（pdata 体 [0x1c8c60,0x1ca5e6)） | **[0x17ff80, 0x180080)** | 0x100 | 指针对 0x14017ff80/0x140180080；读点 0x1401c8f48 `mov eax,[rdx+rdi]`（基址 0x14017ff80）；反编译读链覆盖 +0x14 与 +0x6c..+0x100（保守按全 0x100 窗口） | raw E8 0x1c8995、0x1c8bba（pdata[0x1c7b10,0x1c8c57) 混淆体，Monitor 导航处理簇） |
| H4 = FUN_1401c6160 | 0x1c6160 / 0x1c5160（pdata 体 [0x1c6160,0x1c7b0d)） | **[0x65600c, 0x65610c)** | 0x100 | 双指针 0x14065600c/0x14065610c（0x1401c6294/0x1401c62a6 装载）；从尾向头步进的 MurmurHash2 族（乘子 0x5bd1e995，rol 0xf）读链；参数 0xd40/0x7a0 为混淆上下文常量 | **Ghidra 确认 E8 0x68e6b（文件 0x6826b，FUN_1400670d0=OnBeforeBrowse quiz 分支内 `e8 f0 d2 15 00`）** |

**附加发现（第 5/第 6 个自检，同样影响 patch 决策）：**

- **FUN_1400ba140**（pdata 体 [0xba140,0xbbb11)，混淆）：亦以 0x14004f6e4 为基址做哈希（0x1400ba25c 装载、0x1400ba2ee `imul r15d,[r13]` 读，rol/imul/xor 链）→ **与 H2 共享起点 0x14004f6e4**，终点未在静态对齐中显式确认（保守：凡 H2 区间内 patch 同时暴露于本检查）。
- **FUN_1402424c0**（自身完整性，混淆；调用者 FUN_140050d70/FUN_140065fe0/FUN_1401bd380，即导航事件触发）：FNV-1a 族对**推断区间 [0x14015efd4, 0x140162738]** 滚动哈希（长度 0x2764，覆盖启动链自检簇；来源为反编译记录 {0x4015efd4,1}→终止 0x140162738，混淆体中终点语义**待动态确认**，下文距离按该区间计算并标注不确定性）。
- 四检查器自身代码均不在彼此受检区间内（无嵌套自毁）。

---

## 14) 目标/调用点 vs 受检区间交叉判定

判定基准（RVA）：H1=[0x6620d0,0x6621d0)　H2=[0x4f6e4,0x5aee4)　H3=[0x17ff80,0x180080)　H4=[0x65600c,0x65610c)　H5(推断)=[0x15efd4,0x162738)

| 目标/调用点 | RVA | 距 H1 | 距 H2 | 距 H3 | 距 H4 | 距 H5 | 判定 |
|---|---|---|---|---|---|---|---|
| FUN_140182c00 入口 | 0x182c00 | 0x4df4d0 | 0x127d1c | 0x2b80 | 0x4d340c | 0x204c8 | 安全 |
| FUN_140225cb0 入口 | 0x225cb0 | 0x43c420 | 0x1cadcc | 0xa5c30 | 0x43035c | 0xc3578 | 安全 |
| FUN_140262690 入口 | 0x262690 | 0x3ffa40 | 0x2077ac | 0xe2610 | 0x3f397c | 0xfff58 | 安全 |
| FUN_140261340 入口 | 0x261340 | 0x400d90 | 0x20645c | 0xe12c0 | 0x3f4ccc | 0xfec08 | 安全 |
| FUN_1402538b0 入口 | 0x2538b0 | 0x40e820 | 0x1f89cc | 0xd3830 | 0x40275c | 0xf1178 | 安全 |
| FUN_140265d60 入口 | 0x265d60 | 0x3fc370 | 0x20ae7c | 0xe5ce0 | 0x3f02ac | 0x103628 | 安全 |
| FUN_140265c50 入口 | 0x265c50 | 0x3fc480 | 0x20ad6c | 0xe5bd0 | 0x3f03bc | 0x103518 | 安全 |
| FUN_14025ad10 入口 | 0x25ad10 | 0x4073c0 | 0x1ffe2c | 0xdac90 | 0x3fb2fc | 0xf85d8 | 安全 |
| FUN_1402400c0 入口 | 0x2400c0 | 0x422010 | 0x1e51dc | 0xc0040 | 0x415f4c | 0xdd988 | 安全 |
| α TerminateProcess 点 | 0x22bd57 | 0x436379 | 0x1d0e73 | 0xabcd7 | 0x42a2b5 | 0xc961f | 安全 |
| FUN_140262510 入口 | 0x262510 | 0x3ffbc0 | 0x20762c | 0xe2490 | 0x3f3afc | 0xffdd8 | 安全 |
| FUN_140265f70 入口 | 0x265f70 | 0x3fc160 | 0x20b08c | 0xe5ef0 | 0x3f009c | 0x103838 | 安全 |
| FUN_1402a8500 入口 | 0x2a8500 | 0x3b9bd0 | 0x24d61c | 0x128480 | 0x3adb0c | 0x145dc8 | 安全 |
| **182c00 调用点 0x50ce9** | 0x50ce9 | 0x6113e7 | IN | 0x12f297 | 0x605323 | 0x10e2eb | **会触发自检** |
| **182c00 调用点 0x51ad0** | 0x51ad0 | 0x610600 | IN | 0x12e4b0 | 0x60453c | 0x10d504 | **会触发自检** |
| 施加点 0x15dc90 | 0x15dc90 | 0x504440 | 0x102dac | 0x222f0 | 0x4f837c | 0x1344 | 安全 |
| 撤销点 0x1589c7 | 0x1589c7 | 0x509709 | 0xfdae3 | 0x275b9 | 0x4fd645 | 0x660d | 安全 |
| 魔数写 0x16bac0 | 0x16bac0 | 0x4f6610 | 0x110bdc | 0x144c0 | 0x4ea54c | 0x9388 | 安全 |
| WM_CLOSE 读 0x190d59 | 0x190d59 | 0x4d1377 | 0x135e75 | 0x10cd9 | 0x4c52b3 | 0x2e621 | 安全 |
| γ 派发 0x22d781/0x22d78c | 0x22d78c | 0x434944 | 0x1d28a8 | 0xad70c | 0x428880 | 0xcb054 | 安全 |
| PTC4 派发 0x236435/0x236448 | 0x236448 | 0x42bc88 | 0x1db564 | 0xb63c8 | 0x41fbc4 | 0xd3d10 | 安全 |
| ClearHist 派发 0x2243ff/0x22440e | 0x22440e | 0x43dcc2 | 0x1c952a | 0xa438e | 0x431bfe | 0xc1cd6 | 安全 |
| 看门狗臂 0x2c73cb | 0x2c73cb | 0x39ad05 | 0x26c4e7 | 0x14734b | 0x38ec41 | 0x164c93 | 安全 |
| 看门狗臂 0x2c740b | 0x2c740b | 0x39acc5 | 0x26c527 | 0x14738b | 0x38ec01 | 0x164cd3 | 安全 |
| 看门狗臂 0x2c744b | 0x2c744b | 0x39ac85 | 0x26c567 | 0x1473cb | 0x38ebc1 | 0x164d13 | 安全 |
| 看门狗臂 0x2c748b | 0x2c748b | 0x39ac45 | 0x26c5a7 | 0x14740b | 0x38eb81 | 0x164d53 | 安全 |
| wd→265c50 0x2c7356 | 0x2c7356 | 0x39ad7a | 0x26c472 | 0x1472d6 | 0x38ecb6 | 0x164c1e | 安全 |
| wd→265d60 0x2c757c | 0x2c757c | 0x39ab54 | 0x26c698 | 0x1474fc | 0x38ea90 | 0x164e44 | 安全 |
| H4 调用点 0x68e6b | 0x68e6b | 0x5f9265 | 0xdf87 | 0x117115 | 0x5ed1a1 | 0xf6169 | 安全 |
| FUN_1402c6710 入口 | 0x2c6710 | 0x39b9c0 | 0x26b82c | 0x146690 | 0x38f8fc | 0x163fd8 | 安全 |
| FUN_14016b880 入口 | 0x16b880 | 0x4f6850 | 0x11099c | 0x14700 | 0x4ea78c | 0x9148 | 安全 |
| FUN_140157f10 入口 | 0x157f10 | 0x50a1c0 | 0xfd02c | 0x28070 | 0x4fe0fc | 0x70c4 | 安全 |

- 90 个 182c00 调用点中：**仅 0x50ce9、0x51ad0 落在 H2 受检区间内**（且同受 FUN_1400ba140 检查威胁）；其余 88 个与四个确定区间 + H5 推断区间的最近距离分布：最近邻 H3 53 个（最小 0x8961，即 0x17dc7f）、H2 18 个（最小 0x9c0f）、H5 19 个（最小 0x1254，即施加点 0x15dc90——注意施加点距 H5 推断区间仅 0x1344，若 H5 边界确认有出入需复核）。
- FUN_14005c420 检查器自身入口 0x5c420 距 H2 终点仅 **0x153c**（检查器贴着 H2 区间末尾），但其入口字节不在任何受检区间内。

---

## 15) FUN_1402c6710 内四条“周期检查臂发”调用点

看门狗（WM_TIMER 0x3fa → thunk 0x1402c66f0 → FUN_1402c6710，pdata 体 [0x2c6710,0x2c7aee)）四条臂（E8 扫描 + Ghidra 调用清单双重确认，各恰好 1 个调用点）：

| 计数器 | 调用点 RVA | 文件偏移 | 字节 | 目标 | 计数器路径（同址字节） | 距受检区间 |
|---|---|---|---|---|---|---|
| 0x41f8 | 0x2c73cb | 0x2c67cb | `e8 10 5d fb ff` | FUN_14027d0e0（watched 进程存活/路径复查；空表→FUN_140265f70 上报→FUN_140182c00(-1)） | `mov eax,[r8+0x41f8]; test; jz 跳过; dec; 再取; test; je 触发; cmp eax,0x384; jbe 跳过` | 外 H3+0x14734b |
| 0x41fc | 0x2c740b | 0x2c680b | `e8 30 32 fb ff` | FUN_14027a640（第二周期环境检查；失败→FUN_140265f70→FUN_140182c00(-1)） | `mov eax,[r8+0x41fc]; test; jz 跳过; dec; 再取; test; je 触发; cmp eax,0x384; jbe 跳过` | 外 H3+0x14738b |
| 0x4200 | 0x2c744b | 0x2c684b | `e8 20 8c fb ff` | FUN_140280070（驱动会话/进程表刷新→FUN_14022dd10 链） | `mov eax,[r8+0x4200]; test; jz 跳过; dec; 再取; test; je 触发; cmp eax,0x384; jbe 跳过` | 外 H3+0x1473cb |
| 0x4204 | 0x2c748b | 0x2c688b | `e8 f0 73 fb ff` | FUN_14027e880（第四周期检查臂） | `mov eax,[r8+0x4204]; test; jz 跳过; dec; 再取; test; je 触发; cmp eax,0x384; jbe 跳过` | 外 H3+0x14740b |

臂发门控字节（以 0x41f8 臂为例，0x1402c7390–0x1402c73d0）：`4c 8b 05 51 7e a3 00 / 41 8b 80 f8 41 00 00 / 85 c0 / 74 35 / ff c8 / 41 89 80 f8 41 00 00 / … / 3d 84 03 00 00 / 76 13 / 48 8b 0d c5 7b a3 00 / e8 10 5d fb ff`——即“计数器非零且每拍递减，==0 或 >0x384 时触发”。四臂同构，仅偏移 0x41f8/0x41fc/0x4200/0x4204 不同。

---

## 附：全部入口目标速查（入口前 16 字节已验证）

| 函数 | RVA | 文件偏移 | pdata 体大小 | 入口前 16 字节 | 入口首 16 字节 | 距最近受检区间 |
|---|---|---|---|---|---|---|
| FUN_140182c00 | 0x182c00 | 0x182000 | 0x17 | `5f 5e 5d c3 cc cc cc cc cc cc cc cc cc cc cc cc` | `40 53 55 57 41 56 41 57 48 83 ec 30 4c 63 fa 4c` | 外 H3+0x2b80 |
| FUN_140225cb0 | 0x225cb0 | 0x2250b0 | 0x1bd4 | `49 8b e3 41 5f 41 5e 41 5d 41 5c 5d c3 cc cc cc` | `48 89 5c 24 10 55 56 57 41 54 41 55 41 56 41 57` | 外 H3+0xa5c30 |
| FUN_140262690 | 0x262690 | 0x261a90 | 0x14c0 | `49 8b 73 20 49 8b 7b 28 49 8b e3 41 5e c3 cc cc` | `48 8b c4 48 89 58 08 48 89 70 10 48 89 78 18 55` | 外 H3+0xe2610 |
| FUN_140261340 | 0x261340 | 0x260740 | 0x11ce | `00 00 49 8b 5b 10 49 8b 73 18 49 8b e3 5f c3 cc` | `48 89 5c 24 08 48 89 74 24 10 48 89 7c 24 18 55` | 外 H3+0xe12c0 |
| FUN_1402538b0 | 0x2538b0 | 0x252cb0 | 0xc0e | `5e 5d 5b c3 cc cc cc cc cc cc cc cc cc cc cc cc` | `89 54 24 10 48 89 4c 24 08 53 55 56 57 41 54 41` | 外 H3+0xd3830 |
| FUN_140265d60 | 0x265d60 | 0x265160 | 0x146 | `5b c3 ff 15 38 4a 8b 00 48 83 c4 20 5b c3 cc cc` | `40 53 48 83 ec 40 48 8b 05 7b 94 a9 00 48 8b d9` | 外 H3+0xe5ce0 |
| FUN_140265c50 | 0x265c50 | 0x265050 | 0x7a | `40 41 5f 5e 5b c3 cc cc cc cc cc cc cc cc cc cc` | `48 89 5c 24 08 57 48 83 ec 20 48 83 b9 60 6b 04` | 外 H3+0xe5bd0 |
| FUN_14025ad10 | 0x25ad10 | 0x25a110 | 0xdc7 | `cf aa 25 00 cf aa 25 00 cc cc cc cc cc cc cc cc` | `48 89 4c 24 08 55 53 56 57 41 54 41 55 41 56 41` | 外 H3+0xdac90 |
| FUN_1402400c0 | 0x2400c0 | 0x23f4c0 | 0x34 | `41 5f 41 5e 41 5d 41 5c 5f c3 cc cc cc cc cc cc` | `4c 8b dc 55 56 41 55 49 8d ab 78 fa ff ff 48 81` | 外 H3+0xc0040 |
| FUN_140262510 | 0x262510 | 0x261910 | 0x17e | `c9 45 33 c0 33 d2 33 c9 e8 13 4e 83 00 cc cc cc` | `48 89 5c 24 10 48 89 74 24 18 48 89 7c 24 20 41` | 外 H3+0xe2490 |
| FUN_140265f70 | 0x265f70 | 0x265370 | 0x3fa | `ea 01 75 ec 41 88 12 c3 41 c6 00 00 c3 cc cc cc` | `48 89 5c 24 18 55 56 57 48 8d ac 24 70 ed ff ff` | 外 H3+0xe5ef0 |
| FUN_1402a8500 | 0x2a8500 | 0x2a7900 | 0xdf | `5f c3 cc cc cc cc cc cc cc cc cc cc cc cc cc cc` | `48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 48` | 外 H3+0x128480 |

---

## 汇总：可安全 patch 位点表

“安全”= 该字节窗口不在第 13 节任何受检区间内（就四个确定自检 + H5 推断而言），静态字节替换不会改变任一自检哈希输入。

| 用途 | 位点（RVA / 文件偏移） | 原始字节 | 语义一句话 | 受检距离 |
|---|---|---|---|---|
| 杀“中央处置器”单点（最省字节） | 0x182c00 入口 / 0x182000 | ``40 53 55 57 41 56 41 57…`` | 检查失败→诊断/关窗总分发，函数级失效即全部 90 个调用点同时哑火 | 外 H3+0x2b80 |
| 杀 γ 投屏查杀 | 派发 lea 0x22d781 / 0x22cb81 | ``4c 8d 05 08 4f 03 00`` | 启动扫描内 _beginthreadex 派发 FUN_140262690（可改 jmp 短跳过 call 0x22d78c） | 外 H3+0xad701 |
| 杀 PTC4 内存扫描 | 派发 lea 0x236435 / 0x235835 | ``4c 8d 05 04 af 02 00`` | FUN_140235580 混淆体内节流派发 FUN_140261340 线程 | 外 H3+0xb63b5 |
| 杀 WinRT ClearHistory 调用 | 派发 lea 0x2243ff / 0x2237ff | ``4c 8d 05 0a e1 03 00`` | 混淆体 0x223fc0 内派发 FUN_140262510 线程 | 外 H3+0xa437f |
| 杀 β 击杀收敛点 | 4 调用点 0x245cef/0x245e28/0x246084/0x2460ed | 各 `e8 xx xx xx xx` | FUN_140245530 对 Office/AutoHotkey/Print/MiraCast 窗口属主的击杀 | 外 H3+0xc5c6f |
| 杀进程关闭执行体调用 | 6 调用点 0x22cf69/0x230547/0x2324b9/0x232829/0x2443cf/0x28c927 | 各 `e8 xx xx xx xx` | 启动/周期/子窗口/对话框四路对 FUN_140225cb0 的调用 | 外 H3+0xacee9 |
| 杀窗口枚举/进程复扫（看门狗内） | 0x2c757c、0x2c7356 / 0x2c697c、0x2c6756 | `e8 df e7 f9 ff` / `e8 f5 e8 f9 ff` | 每 tick 的 EnumWindows 调度与周期进程复扫入口 | 外 H3+0x1474fc |
| 杀四条周期检查臂 | 0x2c73cb/0x2c740b/0x2c744b/0x2c748b / 文件 0x2c67cb.. | `e8 10 5d fb ff` 等 | watched 进程/环境/驱动复查四臂（空表处置会走 FUN_140182c00） | 外 H3+0x14734b |
| 杀检查失败遥测 | 265f70 的 5 调用点（0x254575/0x25484c/0x27a8a4/0x27d353/0x280546） | 各 `e8 xx xx xx xx` | 机构/考试/PII+reason 的 HTTP 上报 | 外 H3+0xd44f5 |
| 杀 WDA 施加 | 0x16e03e / 0x16d43e（另 5 个调用点见第 7 节） | ``e8 cd cc 0e 00`` | 主窗口 SetWindowDisplayAffinity(1) 录制防护开关（含混淆区 5 个重复施加点需一并处理） | 外 H5+0xb906 |
| 只杀策略施加、保留撤销 | 施加 0x15dc90 / 0x15d090 | ``b9 01 00 00 00 e8 2b 24 0e 00`` | InitInstance 的注册表策略施加调用；撤销点 0x1589c7 原样保留 | 外 H5+0x1344 |
| 杀 α 内联 TerminateProcess | 0x22bd57 / 0x22b157 | ``ff 15 63 e5 8e 00`` | 启动扫描内定向自动终止（策略允许即 TerminateProcess(h,0)） | 外 H3+0xabcd7 |
| 强开 WM_CLOSE（运行时写槽） | 0x16bac0 / 0x16aec0 | ``c7 05 ee 36 b9 00 32 79 06 00`` | OnExitUnconditionally 置 0x67932 的写入指令（文件级 patch 该槽不可行，槽本体零初始化） | 外 H5+0x9388 |
| 中和 H4 自检 | 调用点 0x68e6b / 0x6826b | ``e8 f0 d2 15 00`` | OnBeforeBrowse quiz 分支调用 FUN_1401c6160（0x100 字节区间校验） | 外 H2+0xdf87 |
| 中和 H1/H2/H3 自检（混淆区内） | 0x165ed3、0x1a5393、0x1c8995 等（见第 13 节） | 各 `e8 xx xx xx xx` | 三个哈希检查的 raw 调用点（Ghidra 无指令定义，capstone 对齐后可定位） | 外 H3+0x48915 |

**不可直接 patch（会触发自检）：**

| 位点 | RVA / 文件偏移 | 落入区间 | 含义 |
|---|---|---|---|
| 182c00 调用点 #3 | 0x50ce9 / 0x500e9 | H2（且暴露于 FUN_1400ba140） | FUN_140050d70 家族混淆体前段 `mov edx,0x22; call 0x140182c00` |
| 182c00 调用点 #4 | 0x51ad0 / 0x50ed0 | H2（且暴露于 FUN_1400ba140） | FUN_140050d70 密码页失败码 9 → 中央处置 |

对这两点如需 patch，必须先中和 H2/FUN_1400ba140（其调用点 0x1a5393/0x1ca380 在混淆区，或运行时在检查执行后再写内存）。其余全部目标/调用点（含看门狗四臂、施加/撤销双点、γ/PTC4/ClearHistory 派发、α 终止点、魔数写入/读取指令、遥测链各调用点）均无哈希自检覆盖，属静态字节替换可直接实施的位点。

---

## 方法与证据链

- 字节证据：pefile 直读 PE 原始文件（SHA256 复核）；capstone 5.0.7 对齐反汇编；.pdata（21383 条 RUNTIME_FUNCTION）解析用于混淆区函数归属。
- 引用证据：Ghidra 12.1.4 headless（`analyzeHeadless.bat <workspace>/LD-A/ghidra-proj\exe LDExe -process LockDownBrowser.exe -noanalysis -scriptPath … -postScript PatchMapProbe.java`），引用管理器 getReferencesTo 输出与指令级 getInstructionAt 验证；反编译产物 `_manifest.tsv` 交叉比对。
- 冲突裁决：Ghidra 在混淆体未建立指令处（37 个 182c00 调用点、WDA 6 个调用点等）以 capstone 多起点对齐反汇编为准确认“真实调用指令”；E8 rel32 指定目标为确定性算术，误命中的先验概率≈2^-32/命中。
- 产物：扫描器 `<workspace>/work/scan1.py`（raw 输出 `scan1-out.txt`）、Ghidra 探针 `<workspace>/work/PatchMapProbe.java`（输出 `ghidra-probe.txt`）、本表生成器 `<workspace>/work/gen_report.py`。
