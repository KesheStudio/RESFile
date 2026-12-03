# RES v2 打包器

独立 C++17 命令行工具，按照随附的 RES v2 规格实现打包、列表、单文件提取、完整解包、分卷和逐帧加密。

## 1. 构建环境

目标环境：Windows 11 + MSYS2 UCRT64 + GCC + Make。

```bash
pacman -S mingw-w64-ucrt-x86_64-gcc \
          mingw-w64-ucrt-x86_64-make \
          mingw-w64-ucrt-x86_64-zstd \
          mingw-w64-ucrt-x86_64-openssl \
          mingw-w64-ucrt-x86_64-argon2
make
```

Linux 开发/测试环境：

```bash
sudo apt install g++ make libzstd-dev libssl-dev libargon2-1
make
```

编译参数启用了 `-std=c++17 -O2 -Wall -Wextra -Wpedantic -D_FILE_OFFSET_BITS=64`。本次已在 Linux x86-64 GCC 环境编译并执行测试；当前环境没有 MinGW 交叉编译器，因此 Windows UCRT64 的最终编译仍需在目标环境执行 `make` 验证。

## 2. 命令

```text
res pack <目录|manifest.txt> [输出路径] [选项]
res list <包文件.res|分卷入口.res.001>
res extract <包文件.res|分卷入口.res.001> <包内路径> <输出文件> [--password 密码]
res unpack <包文件.res|分卷入口.res.001> <输出目录> [--password 密码] [--jobs N]
```

Manifest 每行格式：

```text
源文件路径|/包内路径
```

空行和以 `#` 开头的行会被忽略。包内路径必须以 `/` 开头。

## 3. 打包选项

| 选项 | 说明 |
|---|---|
| `--volume-size <bytes>` | 分卷大小，默认 2 GiB；`0` 表示不分卷 |
| `--fast` | Zstd Level 3 |
| `--best` | Zstd Level 12 |
| `--password <pass>` | 启用 AES-256-GCM 逐帧加密，默认 Argon2id |
| `--kdf <argon2id\|pbkdf2>` | 指定 KDF；PBKDF2-SHA256 使用 600,000 次迭代 |
| `--copyright <text>` | UTF-8 版权信息 |
| `--frame-size <bytes>` | 帧大小，必须为 64 KiB 至 64 MiB 之间的 2 次幂，默认 4 MiB |
| `--jobs <N>` | 最大并行压缩任务数，默认使用硬件并发数 |

## 4. 实现情况与限制

- 目录和 Manifest 打包；文件路径 UTF-8 校验及规范要求的路径穿越防护。
- 每帧独立 Zstd 压缩；压缩任务并行，使用有界队列控制在途帧内存。
- SHA-256 完整性校验；读取兼容 HashAlg=1 的 MD5 包。
- AES-256-GCM 逐帧加密；支持 Argon2id 和 PBKDF2-SHA256。Argon2id 运行时动态加载，缺少运行库时可选择 PBKDF2。
- 分卷按 `.res.001`、`.res.002` 命名；`VolumeStream` 提供跨卷逻辑读取。
- `extract` 只解压覆盖目标文件的帧；`extract` 和 `unpack` 均支持帧并行解压。
- `unpack` 将解压帧暂存在内存，并在解压前检查总解压大小是否超过可用物理内存的 80%；超限时请使用 `extract` 逐文件提取。
- 字典训练属于规范允许不实现的可选扩展，当前未实现；因此 `--best` 目前只启用 Level 12。
- `--no-hash` 不接受：规范没有定义无 Hash 包的标识方式，写出此类包会令读取端无法可靠判断是否应跳过完整性校验。

## 5. 规格偏移说明

原规范示意图写有 `Header (12B)`，但明确字段偏移规定 Magic 位于 0、MetaLen 位于 4、Meta 从 8 开始；Meta 内 Hash 字段位于偏移 4，因此 Hash 的绝对偏移为 12。实现遵循明确的字段偏移：Header 实际为 8 字节，Meta 从绝对偏移 8 开始，Hash 校验范围为 `[12, EOF)`，并在计算前将绝对偏移 `[12, 44)` 的 Hash 字段置零。

## 6. 测试

```bash
make
./tests/smoke.sh ./res
```

Smoke tests 覆盖基础打包/解包、单文件提取、SHA-256 篡改检测、非法路径拒绝、加密/错误密码拒绝、多帧压缩和分卷读取。

## Compression progress

`res pack` displays a live progress bar on standard error during the frame-compression stage. It reports the completed frame count, logical input bytes processed, percentage, elapsed-rate-based ETA, and finishes with a newline. The bar updates as compressed frames are committed in their required frame-index order; parallel workers do not write to the terminal directly.

## 自适应磁盘 I/O 占用控制

`res pack` 默认使用 `--disk-usage 90`，将系统磁盘活动时间作为目标上限：采样到磁盘活动时间达到或超过 90% 时，打包线程会短暂等待，低于阈值后继续 I/O。它限制的是磁盘繁忙程度，不是磁盘容量，也不是固定 MB/s 速率；实际吞吐量由磁盘、文件系统、其他进程和压缩速度共同决定。

可通过 `--disk-usage 80` 调低目标，或使用 `--disk-usage 0` 关闭限制。Windows 使用 PDH 的 `PhysicalDisk(_Total)\% Disk Time` 计数器；Linux 使用 `/proc/diskstats` 的设备 I/O busy time 采样。该控制为尽力而为的系统级反馈调节，不保证所有存储驱动/虚拟磁盘上都能精确维持指定百分比。
