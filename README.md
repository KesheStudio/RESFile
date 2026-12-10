# RES — 通用压缩归档格式

RES 是一个独立的 C++17 命令行归档格式和工具。它是一个通用压缩归档格式；不绑定于游戏、引擎、运行时资源加载或任何特定应用。

本项目**仅实现 RES v3**。它拒绝 RES v2 及所有未知格式版本；没有旧版解析器或兼容模式。

## 构建

### Windows 11 / MSYS2 UCRT64

```bash
pacman -S mingw-w64-ucrt-x86_64-gcc \
          mingw-w64-ucrt-x86_64-make \
          mingw-w64-ucrt-x86_64-zstd \
          mingw-w64-ucrt-x86_64-openssl \
          mingw-w64-ucrt-x86_64-argon2
make
```

### Linux

```bash
sudo apt install g++ make libzstd-dev libssl-dev libargon2-1
make
```

Argon2id 实现在运行时动态加载（Windows 上为 `argon2.dll` 或 `libargon2-1.dll`，Linux 上为 `libargon2.so.1`/`libargon2.so`）。如果不可用，则无法打开加密归档；请安装 Argon2 运行时。RES v3 仅使用 Argon2id。

```bash
make test
```

项目使用 C++17、`-Wall -Wextra -Wpedantic` 和 64 位文件偏移编译。当前开发/测试环境为 Linux x86-64。Windows UCRT64 仍需在目标环境中构建和测试；此处不声称已完成 Windows 运行时测试。

## 命令

```text
res pack <input-dir|manifest.txt> [output.res] [options]
res list <archive.res|archive.res.001> [options]
res extract <archive> <pack-path> <output-file> [options]
res unpack <archive> <output-dir> [options]
res keygen <private.pem> <public.pem> [--passphrase-env VAR]
res verify <archive> --public-key <trusted-public.pem>
```

清单格式（每行一个文件）：

```text
source-file-path|/path/inside/archive
```

空行和以 `#` 开头的行会被忽略。归档路径为 UTF-8，使用 `/`，以 `/` 开头，并拒绝路径穿越片段。

### 典型的签名 + 加密工作流

```bash
# 生成签名身份（私钥使用环境变量中的口令加密）
export RES_SIGN_PASSPHRASE='a separate private-key passphrase'
res keygen signing-private.pem signing-public.pem --passphrase-env RES_SIGN_PASSPHRASE

# 创建受密码保护的归档并签名
export RES_ARCHIVE_PASSWORD='a long random archive password'
res pack ./documents documents.res \
  --password-env RES_ARCHIVE_PASSWORD \
  --sign-key signing-private.pem \
  --sign-key-passphrase-env RES_SIGN_PASSPHRASE

# 解包前验证来源/完整性，然后要求可信签名
res verify documents.res --public-key signing-public.pem
res unpack documents.res ./restored \
  --password-env RES_ARCHIVE_PASSWORD \
  --public-key signing-public.pem \
  --require-signature
```

归档密码和私钥口令用途不同。公钥应通过独立于归档的可信渠道分发。

### `pack` 选项

| 选项 | 含义 |
|---|---|
| `--password <pass>` | 加密帧和 MappingTable；默认使用 Argon2id |
| `--password-env <VAR>` | 从环境变量读取归档密码，避免命令行暴露 |
| `--argon2-memory <KiB>` | Argon2id 内存成本；默认 65536，允许 8192–262144 KiB |
| `--argon2-time <N>` | Argon2id 时间成本；默认 3，允许 1–20 |
| `--argon2-parallelism <N>` | Argon2id 并行度；默认 1，允许 1–64 |
| `--sign-key <private.pem>` | 使用 Ed25519 签名归档 |
| `--sign-key-passphrase-env <VAR>` | 加密的 Ed25519 私钥 PEM 的口令 |
| `--volume-size <bytes>` | 物理卷大小；默认 2 GiB，`0` 禁用分卷 |
| `--frame-size <bytes>` | 逻辑帧大小；2 的幂，从 64 KiB 到 64 MiB，默认 4 MiB |
| `--fast` | Zstandard 级别 3 |
| `--best` | Zstandard 级别 12 |
| `--jobs <N>` | 并行帧压缩工作线程数 |
| `--disk-usage <0..100>` | 自适应系统磁盘活动时间目标；默认 90，`0` 禁用 |
| `--copyright <text>` | UTF-8 归档版权元数据 |

使用 `--password` 时，v3 MappingTable 会自动加密。这会隐藏内部文件路径和每文件大小。帧表、帧数、总未压缩大小、归档时间戳和版权字段仍然可见；v3 不声称隐藏所有流量/大小元数据。

### `list`、`extract` 和 `unpack` 选项

- `--password <pass>` 或 `--password-env <VAR>`：读取加密的 MappingTable 和文件内容所必需。
- `--public-key <trusted-public.pem>`：使用此外部可信密钥验证签名。
- `--require-signature`：拒绝未签名归档。需要 `--public-key` 进行签名者身份验证。
- `extract` 和 `unpack` 还接受 `--jobs <N>`（1–64）。

不带密码的 `list` 仍可显示公开归档元数据，但会报告文件列表已加密。`res verify` 检查归档 SHA-256，并需要可信公钥来验证 Ed25519 签名。

## v3 安全设计

- **密码 KDF：** Argon2id 是唯一支持的密码 KDF。默认值为 `t=3`、`m=65536 KiB`、`p=1`。读取端硬限制将内存上限设为 256 MiB，并在 KDF 执行前验证所有参数。
- **密钥分离：** Argon2id 生成主密钥；HKDF-SHA256 使用不同的上下文标签派生独立的帧密钥和 MappingTable 密钥。
- **帧加密：** AES-256-GCM，每次 AEAD 操作对应一个独立的压缩帧。96 位 nonce 由随机 32 位归档前缀后跟 64 位小端帧索引组成。帧索引在各卷之间全局唯一，绝不因卷边界而重置。AAD 绑定格式、帧索引、解压偏移、帧大小、总逻辑大小和帧数。
- **元数据加密：** MappingTable 使用 AES-256-GCM，拥有独立派生密钥、独立随机 nonce，AAD 绑定总明文大小、映射明文大小、帧数、帧表偏移、映射偏移和存储的映射大小。
- **SaltVault：** 16 字节随机 KDF 盐被拆分为四个片段，分散在 256 字节随机区域中。公开的随机布局种子决定片段位置。这仅是布局混淆；盐和种子是公开的，分散不会增加密码学熵，也不会实质性增加暴力破解成本。
- **完整性：** SHA-256 检测损坏。仅靠未签名的 SHA-256 无法阻止恶意方重写归档并重新计算摘要。
- **数字签名：** Ed25519 对包含归档前缀 SHA-256 摘要的域分离消息进行签名。签名块存储公钥指纹和签名，而非信任锚。验证必须使用通过可信外部渠道提供的公钥。`--require-signature` 强制执行此策略。
- **私钥处理：** 将私钥排除在归档和源代码管理之外。`res keygen` 可以使用 `--passphrase-env` 创建口令加密的 PEM；在 POSIX 上，私钥文件限制为所有者读写。请安全备份密钥。丢失私钥不会阻止读取现有归档，但会阻止以该身份签署新归档。
- **密码处理：** 优先使用 `--password-env`，避免在 shell 历史和进程参数列表中暴露密码。使用高熵密码；没有 KDF 能使弱密码安全。

二进制布局和密码学覆盖规则见 [`FORMAT-V3.md`](FORMAT-V3.md)。

## 实现说明

- 读取器仅接受 RES v3。RES v2 和未知版本会被拒绝。
- Zstandard 字典训练尚未实现。`--best` 仅改变压缩级别。
- `unpack` 当前将完整的解压逻辑流保存在内存中，并拒绝超过可用物理内存 80% 的归档。对于大型归档中的单个文件，请使用 `extract`。
- `extract` 仅解码与请求文件范围相交的帧，使用有界有序流水线，而非缓冲整个目标文件。
- 卷是名为 `.res.001`、`.res.002` 等的逻辑字节流切片；密码学帧索引与卷边界无关。
- 读取器安全限制将 MappingTable 大小上限设为 512 MiB，帧数上限设为 10,000,000。
- 数字签名在打包时是可选的。处理不可信归档的消费者应传递 `--public-key` 和 `--require-signature`。