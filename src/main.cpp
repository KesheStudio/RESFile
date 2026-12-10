#include <chrono>
#include <cctype>
#ifndef _WIN32
#include <unistd.h>
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <deque>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <unordered_map>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <zstd.h>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <pdh.h>
#include <io.h>
#else
#include <dlfcn.h>
#include <sys/statvfs.h>
#endif

namespace fs = std::filesystem;
using Bytes = std::vector<uint8_t>;
static constexpr uint64_t DEFAULT_FRAME = 4ULL * 1024 * 1024;
static constexpr uint64_t DEFAULT_VOLUME = 2ULL * 1024 * 1024 * 1024;
static constexpr uint8_t ENC_AES256_GCM = 1;

// Adaptive disk I/O limiter. This targets system disk active time, not disk
// capacity or a fixed MB/s rate. It pauses I/O briefly when usage reaches limit.
class DiskUsageLimiter
{
    double limit_ = 90.0;
    std::chrono::steady_clock::time_point lastPoll_{};
    double usage_ = 0.0;
    bool haveUsage_ = false;
    bool throttling_ = false;
#ifdef _WIN32
    PDH_HQUERY query_ = nullptr;
    PDH_HCOUNTER counter_ = nullptr;
#else
    std::unordered_map<std::string, uint64_t> previous_;
    std::chrono::steady_clock::time_point previousAt_{};
#endif
    std::mutex mutex_;
    bool poll_locked()
    {
        const auto now = std::chrono::steady_clock::now();
        if (haveUsage_ && now - lastPoll_ < std::chrono::milliseconds(250))
            return true;
#ifdef _WIN32
        if (!query_ || !counter_)
            return false;
        if (PdhCollectQueryData(query_) != ERROR_SUCCESS)
            return false;
        PDH_FMT_COUNTERVALUE value{};
        if (PdhGetFormattedCounterValue(counter_, PDH_FMT_DOUBLE, nullptr, &value) != ERROR_SUCCESS || value.CStatus != ERROR_SUCCESS)
            return false;
        usage_ = std::max(0.0, std::min(100.0, value.doubleValue));
#else
        std::ifstream f("/proc/diskstats");
        if (!f)
            return false;
        std::unordered_map<std::string, uint64_t> current;
        unsigned majorNo = 0, minorNo = 0;
        std::string name;
        uint64_t reads = 0, readsMerged = 0, sectorsRead = 0, readMs = 0, writes = 0, writesMerged = 0, sectorsWritten = 0, writeMs = 0, inProgress = 0, ioMs = 0, weightedMs = 0;
        while (f >> majorNo >> minorNo >> name >> reads >> readsMerged >> sectorsRead >> readMs >> writes >> writesMerged >> sectorsWritten >> writeMs >> inProgress >> ioMs >> weightedMs)
        {
            (void)majorNo;
            (void)minorNo;
            (void)reads;
            (void)readsMerged;
            (void)sectorsRead;
            (void)readMs;
            (void)writes;
            (void)writesMerged;
            (void)sectorsWritten;
            (void)writeMs;
            (void)inProgress;
            (void)weightedMs;
            if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0 || name.rfind("zram", 0) == 0)
                continue;
            current[name] = ioMs;
        }
        if (current.empty())
            return false;
        if (previous_.empty())
        {
            previous_ = std::move(current);
            previousAt_ = now;
            lastPoll_ = now;
            haveUsage_ = true;
            return true;
        }
        const double elapsed = std::chrono::duration<double, std::milli>(now - previousAt_).count();
        if (elapsed <= 0.0)
            return false;
        double maxBusy = 0.0;
        for (const auto &item : current)
        {
            auto it = previous_.find(item.first);
            if (it != previous_.end() && item.second >= it->second)
                maxBusy = std::max(maxBusy, 100.0 * static_cast<double>(item.second - it->second) / elapsed);
        }
        usage_ = std::min(100.0, maxBusy);
        previous_ = std::move(current);
        previousAt_ = now;
#endif
        lastPoll_ = now;
        haveUsage_ = true;
        return true;
    }

public:
    DiskUsageLimiter()
    {
#ifdef _WIN32
        if (PdhOpenQueryW(nullptr, 0, &query_) == ERROR_SUCCESS)
        {
            if (PdhAddEnglishCounterW(query_, L"\\PhysicalDisk(_Total)\\% Disk Time", 0, &counter_) != ERROR_SUCCESS)
            {
                PdhCloseQuery(query_);
                query_ = nullptr;
                counter_ = nullptr;
            }
            else
            {
                PdhCollectQueryData(query_);
            }
        }
#endif
    }
    ~DiskUsageLimiter()
    {
#ifdef _WIN32
        if (query_)
            PdhCloseQuery(query_);
#endif
    }
    void setLimit(double value)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        limit_ = value;
    }
    void checkpoint()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (limit_ <= 0.0)
            return;
        while (poll_locked())
        {
            if (!throttling_ && usage_ >= limit_)
                throttling_ = true;
            const double resumeAt = std::max(0.0, limit_ - 2.0);
            if (throttling_ && usage_ <= resumeAt)
                throttling_ = false;
            if (!throttling_)
                break;
            lock.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            lock.lock();
        }
    }
};
static DiskUsageLimiter g_diskLimiter;
static void disk_io_checkpoint() { g_diskLimiter.checkpoint(); }

struct Error : std::runtime_error
{
    using std::runtime_error::runtime_error;
};
static void require(bool ok, const std::string &msg)
{
    if (!ok)
        throw Error(msg);
}
static uint64_t add64(uint64_t a, uint64_t b)
{
    require(a <= UINT64_MAX - b, "U64 overflow");
    return a + b;
}
static void put8(std::ostream &o, uint8_t v) { o.put(static_cast<char>(v)); }
static void put16(std::ostream &o, uint16_t v)
{
    for (int i = 0; i < 2; i++)
        put8(o, static_cast<uint8_t>(v >> (8 * i)));
}
static void put32(std::ostream &o, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        put8(o, static_cast<uint8_t>(v >> (8 * i)));
}
static void put64(std::ostream &o, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        put8(o, static_cast<uint8_t>(v >> (8 * i)));
}
static void write_all(std::ostream &o, const void *p, size_t n)
{
    o.write(static_cast<const char *>(p), static_cast<std::streamsize>(n));
    require(o.good(), "write failed");
    disk_io_checkpoint();
}
static void read_all(std::istream &i, void *p, size_t n)
{
    i.read(static_cast<char *>(p), static_cast<std::streamsize>(n));
    require(static_cast<size_t>(i.gcount()) == n, "unexpected EOF while reading");
    disk_io_checkpoint();
}
static uint64_t get_file_size(const fs::path &p)
{
    std::error_code ec;
    auto n = fs::file_size(p, ec);
    if (ec)
        throw Error("cannot stat '" + p.string() + "': " + ec.message());
    return n;
}

static bool valid_utf8(const std::string &s)
{
    size_t i = 0;
    while (i < s.size())
    {
        uint8_t c = static_cast<uint8_t>(s[i]);
        if (c <= 0x7f)
        {
            i++;
            continue;
        }
        size_t n = 0;
        uint32_t cp = 0;
        if ((c & 0xe0) == 0xc0)
        {
            n = 2;
            cp = c & 0x1f;
        }
        else if ((c & 0xf0) == 0xe0)
        {
            n = 3;
            cp = c & 0x0f;
        }
        else if ((c & 0xf8) == 0xf0)
        {
            n = 4;
            cp = c & 0x07;
        }
        else
            return false;
        if (i + n > s.size())
            return false;
        for (size_t j = 1; j < n; j++)
        {
            uint8_t d = static_cast<uint8_t>(s[i + j]);
            if ((d & 0xc0) != 0x80)
                return false;
            cp = (cp << 6) | (d & 0x3f);
        }
        if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            return false;
        i += n;
    }
    return true;
}
static bool validate_path(const std::string &p, std::string &err)
{
    if (!valid_utf8(p))
    {
        err = "path is not valid UTF-8";
        return false;
    }
    if (p.empty())
    {
        err = "empty path";
        return false;
    }
    if (p[0] != '/')
    {
        err = "must start with '/'";
        return false;
    }
    if (p.back() == '/')
    {
        err = "trailing slash";
        return false;
    }
    if (p.find("//") != std::string::npos)
    {
        err = "empty segment";
        return false;
    }
    if (p.find('\\') != std::string::npos)
    {
        err = "backslash";
        return false;
    }
    if (p.find('\0') != std::string::npos)
    {
        err = "NUL";
        return false;
    }
    std::string seg;
    for (size_t i = 1; i <= p.size(); i++)
    {
        if (i == p.size() || p[i] == '/')
        {
            if (seg.empty())
            {
                err = "empty segment";
                return false;
            }
            if (seg == "." || seg == "..")
            {
                err = "dot segment";
                return false;
            }
#ifdef _WIN32
            if (seg.back() == '.' || seg.back() == ' ')
            {
                err = "Windows path segment ends with dot or space";
                return false;
            }
            std::string device = seg;
            std::transform(device.begin(), device.end(), device.begin(), [](unsigned char c)
                           { return static_cast<char>(std::toupper(c)); });
            size_t dot = device.find('.');
            if (dot != std::string::npos)
                device.resize(dot);
            while (!device.empty() && (device.back() == '.' || device.back() == ' '))
                device.pop_back();
            bool reserved = device == "CON" || device == "PRN" || device == "AUX" || device == "NUL" || device == "CONIN$" || device == "CONOUT$";
            if (device.size() == 4 && (device.rfind("COM", 0) == 0 || device.rfind("LPT", 0) == 0) && device[3] >= '1' && device[3] <= '9')
                reserved = true;
            if (reserved)
            {
                err = "Windows reserved device name";
                return false;
            }
#endif
            seg.clear();
        }
        else
        {
            seg.push_back(p[i]);
        }
    }
#ifdef _WIN32
    const std::string bad = "<>:\"|?*";
    if (p.find_first_of(bad) != std::string::npos)
    {
        err = "Windows-invalid character";
        return false;
    }
#endif
    return true;
}
static std::string normalize_pack_path(std::string p)
{
    if (!p.empty() && p.front() != '/')
        p.insert(p.begin(), '/');
    std::string e;
    bool ok = validate_path(p, e);
    require(ok, "invalid pack path '" + p + "': " + e);
    return p;
}
static std::string utf8_path(const fs::path &p)
{
    auto u = p.generic_u8string();
    return std::string(reinterpret_cast<const char *>(u.data()), u.size());
}
static uint64_t now_ms()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

static void print_compression_progress(uint64_t doneFrames, uint64_t totalFrames,
                                       uint64_t doneBytes, uint64_t totalBytes,
                                       std::chrono::steady_clock::time_point started)
{
    // Keep the status line below 80 columns to avoid terminal auto-wrapping.
    // Carriage return rewrites this single line; no per-frame newline is emitted.
    constexpr size_t width = 20;
    const double ratio = totalFrames == 0 ? 1.0 : static_cast<double>(doneFrames) / static_cast<double>(totalFrames);
    const size_t filled = std::min(width, static_cast<size_t>(ratio * static_cast<double>(width)));
    char bar[width + 1]{};
    for (size_t i = 0; i < width; ++i)
        bar[i] = i < filled ? '#' : '-';
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    const double bytesPerSecond = elapsed > 0.0 ? static_cast<double>(doneBytes) / elapsed : 0.0;
    const double remainingSeconds = bytesPerSecond > 0.0 && totalBytes >= doneBytes
                                        ? static_cast<double>(totalBytes - doneBytes) / bytesPerSecond
                                        : 0.0;
    std::fprintf(stderr, "\rCompress [%s] %3u%% %llu/%llu %.1f/%.1fMiB ETA %.0fs",
                 bar, static_cast<unsigned>(ratio * 100.0),
                 static_cast<unsigned long long>(doneFrames),
                 static_cast<unsigned long long>(totalFrames),
                 static_cast<double>(doneBytes) / (1024.0 * 1024.0),
                 static_cast<double>(totalBytes) / (1024.0 * 1024.0), remainingSeconds);
    std::fflush(stderr);
    if (doneFrames == totalFrames)
        std::fputc('\n', stderr);
}

struct Entry
{
    std::string path;
    fs::path source;
    uint64_t size = 0, logical = 0;
};
struct Frame
{
    uint64_t compOff = 0, compSize = 0, decOff = 0;
};
struct Meta
{
    uint16_t version = 3;
    uint8_t hashAlg = 2, reserved = 0;
    std::array<uint8_t, 32> hash{};
    std::string copyright;
    uint64_t createMs = 0;
    uint8_t compressAlg = 1;
    uint32_t frameSize = static_cast<uint32_t>(DEFAULT_FRAME);
    uint8_t encAlg = 0, kdfAlg = 0;
    std::array<uint8_t, 16> salt{};
    uint32_t p1 = 0, p2 = 0, p3 = 0;
    uint64_t frameTableOff = 0, mappingOff = 0, mappingSize = 0, frameCount = 0;
    uint32_t flags = 0, saltVaultSize = 0;
    std::array<uint8_t, 16> saltLayoutSeed{};
    std::array<uint8_t, 4> frameNoncePrefix{};
    std::array<uint8_t, 12> mappingNonce{};
    uint64_t totalPlainSize = 0, signatureOffset = 0;
    uint32_t signatureSize = 0;
    uint64_t mappingPlainSize = 0;
};

class VolumeStream
{
    std::vector<fs::path> paths_;
    std::vector<uint64_t> sizes_;
    uint64_t total_ = 0;

public:
    static std::unique_ptr<VolumeStream> open(const fs::path &first)
    {
        auto v = std::unique_ptr<VolumeStream>(new VolumeStream());
        std::string s = utf8_path(first);
        if (s.size() >= 8 && s.substr(s.size() - 8, 5) == ".res.")
        {
            s.resize(s.size() - 8);
        }
        // Accept both base.res and base.res.001.
        std::string base = s;
        fs::path p(first);
        std::string name = utf8_path(p);
        if (name.size() >= 4 && name.substr(name.size() - 4) == ".001")
            base = name.substr(0, name.size() - 4);
        else if (name.size() >= 8 && name.substr(name.size() - 8, 5) == ".res.")
            base = name.substr(0, name.size() - 8);
        fs::path firstVol = fs::u8path(base + ".001");
        if (fs::exists(firstVol))
        {
            for (unsigned n = 1; n <= 999; n++)
            {
                char b[4];
                std::snprintf(b, sizeof(b), "%03u", n);
                fs::path q = fs::u8path(base + "." + b);
                if (!fs::exists(q))
                    break;
                v->paths_.push_back(q);
                v->sizes_.push_back(get_file_size(q));
                v->total_ = add64(v->total_, v->sizes_.back());
            }
        }
        else
        {
            require(fs::exists(first), "input package not found: " + first.string());
            v->paths_.push_back(first);
            v->sizes_.push_back(get_file_size(first));
            v->total_ = v->sizes_[0];
        }
        require(!v->paths_.empty(), "no package volumes found");
        return v;
    }
    uint64_t size() const { return total_; }
    void readAt(uint64_t off, void *dst, size_t len) const
    {
        require(off <= total_ && static_cast<uint64_t>(len) <= total_ - off, "read outside logical volume");
        auto *out = static_cast<uint8_t *>(dst);
        uint64_t pos = off;
        size_t left = len;
        for (size_t n = 0; n < paths_.size() && left; n++)
        {
            if (pos >= sizes_[n])
            {
                pos -= sizes_[n];
                continue;
            }
            size_t take = static_cast<size_t>(std::min<uint64_t>(left, sizes_[n] - pos));
            std::ifstream f(paths_[n], std::ios::binary);
            require(f.good(), "cannot open volume: " + paths_[n].string());
            f.seekg(static_cast<std::streamoff>(pos));
            require(f.good(), "volume seek failed: " + paths_[n].string());
            read_all(f, out, take);
            out += take;
            left -= take;
            pos = 0;
        }
        require(left == 0, "incomplete volume read");
    }
};

static std::array<uint8_t, 32> sha256_file(const fs::path &p, uint64_t begin, uint64_t end, uint64_t zeroBegin, uint64_t zeroLen)
{
    std::ifstream f(p, std::ios::binary);
    require(f.good(), "cannot open for hash: " + p.string());
    f.seekg(static_cast<std::streamoff>(begin));
    require(f.good(), "hash seek failed");
    EVP_MD_CTX *raw = EVP_MD_CTX_new();
    require(raw != nullptr, "EVP_MD_CTX_new failed");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    require(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "SHA-256 init failed");
    std::array<uint8_t, 1 << 16> buf{};
    uint64_t pos = begin;
    while (pos < end)
    {
        size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), end - pos));
        read_all(f, buf.data(), n);
        uint64_t a = pos, b = pos + n, za = zeroBegin, zb = zeroBegin + zeroLen;
        if (a < zb && b > za)
        {
            size_t x = static_cast<size_t>(std::max(a, za) - a), y = static_cast<size_t>(std::min(b, zb) - a);
            std::fill(buf.begin() + static_cast<std::ptrdiff_t>(x), buf.begin() + static_cast<std::ptrdiff_t>(y), 0);
        }
        require(EVP_DigestUpdate(ctx.get(), buf.data(), n) == 1, "SHA-256 update failed");
        pos += n;
    }
    std::array<uint8_t, 32> out{};
    unsigned int n = 0;
    require(EVP_DigestFinal_ex(ctx.get(), out.data(), &n) == 1 && n == 32, "SHA-256 final failed");
    return out;
}

static std::array<uint8_t, 32> sha256_bytes(const uint8_t *data, size_t size)
{
    std::array<uint8_t, 32> out{};
    unsigned int n = 0;
    require(EVP_Digest(data, size, out.data(), &n, EVP_sha256(), nullptr) == 1 && n == 32, "SHA-256 digest failed");
    return out;
}
static std::unique_ptr<BIO, decltype(&BIO_free)> open_key_bio(const fs::path &path, const char *mode)
{
#ifdef _WIN32
    const wchar_t *wideMode = (std::strcmp(mode, "rb") == 0) ? L"rb" : L"wb";
    FILE *file = _wfopen(path.c_str(), wideMode);
    require(file != nullptr, "cannot open key file: " + utf8_path(path));
    BIO *raw = BIO_new_fp(file, BIO_CLOSE);
    if (!raw)
    {
        std::fclose(file);
        throw Error("cannot create key BIO: " + utf8_path(path));
    }
    return {raw, BIO_free};
#else
    std::string native = path.u8string();
    BIO *raw = BIO_new_file(native.c_str(), mode);
    require(raw != nullptr, "cannot open key file: " + utf8_path(path));
    return {raw, BIO_free};
#endif
}
static int pem_password_callback(char *buffer, int size, int, void *userdata)
{
    const auto *pass = static_cast<const std::string *>(userdata);
    if (!pass || pass->empty() || size < 0 || pass->size() > static_cast<size_t>(size))
        return 0;
    std::memcpy(buffer, pass->data(), pass->size());
    return static_cast<int>(pass->size());
}
static std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> load_private_key(const fs::path &path, const std::string &passphrase)
{
    auto bio = open_key_bio(path, "rb");
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio.get(), nullptr, passphrase.empty() ? nullptr : pem_password_callback,
                                            passphrase.empty() ? nullptr : const_cast<std::string *>(&passphrase));
    require(key != nullptr, "cannot parse signing private key PEM: " + path.string());
    require(EVP_PKEY_base_id(key) == EVP_PKEY_ED25519, "signing key must be Ed25519");
    return {key, EVP_PKEY_free};
}
static std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> load_public_key(const fs::path &path)
{
    auto bio = open_key_bio(path, "rb");
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    require(key != nullptr, "cannot parse trusted public key PEM: " + path.string());
    require(EVP_PKEY_base_id(key) == EVP_PKEY_ED25519, "trusted key must be Ed25519");
    return {key, EVP_PKEY_free};
}
static std::array<uint8_t, 32> public_key_fingerprint(EVP_PKEY *key)
{
    int len = i2d_PUBKEY(key, nullptr);
    require(len > 0, "cannot encode Ed25519 public key");
    Bytes der(static_cast<size_t>(len));
    unsigned char *ptr = der.data();
    require(i2d_PUBKEY(key, &ptr) == len, "cannot serialize Ed25519 public key");
    return sha256_bytes(der.data(), der.size());
}
static Bytes signature_message(const std::array<uint8_t, 32> &digest)
{
    static const char domain[] = "RES-V3-ARCHIVE-SIGNATURE";
    Bytes message(domain, domain + sizeof(domain));
    message.insert(message.end(), digest.begin(), digest.end());
    return message;
}
static void sign_digest(EVP_PKEY *key, const std::array<uint8_t, 32> &digest, uint8_t *signature)
{
    EVP_MD_CTX *raw = EVP_MD_CTX_new();
    require(raw != nullptr, "signature context allocation failed");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    require(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key) == 1, "Ed25519 signing init failed");
    Bytes message = signature_message(digest);
    size_t n = 64;
    require(EVP_DigestSign(ctx.get(), signature, &n, message.data(), message.size()) == 1 && n == 64, "Ed25519 signing failed");
}
struct Package;
static void verify_signature(const Package &p, const fs::path &publicKeyPath, bool requireSignature);
static std::string password_from_environment(const std::string &name);

static bool derive_argon2(const std::string &pass, const uint8_t *salt, uint32_t t, uint32_t m, uint32_t lanes, uint8_t *key)
{
#ifdef _WIN32
    HMODULE h = nullptr;
#ifdef LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
    h = LoadLibraryExW(L"argon2.dll", nullptr, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!h)
        h = LoadLibraryExW(L"libargon2.dll", nullptr, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!h)
        h = LoadLibraryExW(L"libargon2-1.dll", nullptr, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
#else
    h = LoadLibraryA("argon2.dll");
    if (!h)
        h = LoadLibraryA("libargon2.dll");
    if (!h)
        h = LoadLibraryA("libargon2-1.dll");
#endif
    if (!h)
        return false;
    using Fn = int (*)(uint32_t, uint32_t, uint32_t, const void *, size_t, const void *, size_t, void *, size_t);
    FARPROC proc = GetProcAddress(h, "argon2id_hash_raw");
    Fn fn = nullptr;
    static_assert(sizeof(fn) == sizeof(proc), "Windows function pointer size mismatch");
    std::memcpy(&fn, &proc, sizeof(fn));
    bool ok = fn && fn(t, m, lanes, pass.data(), pass.size(), salt, 16, key, 32) == 0;
    FreeLibrary(h);
    return ok;
#else
    void *h = dlopen("libargon2.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!h)
        h = dlopen("libargon2.so", RTLD_NOW | RTLD_LOCAL);
    if (!h)
        return false;
    using Fn = int (*)(uint32_t, uint32_t, uint32_t, const void *, size_t, const void *, size_t, void *, size_t);
    auto fn = reinterpret_cast<Fn>(dlsym(h, "argon2id_hash_raw"));
    bool ok = fn && fn(t, m, lanes, pass.data(), pass.size(), salt, 16, key, 32) == 0;
    dlclose(h);
    return ok;
#endif
}
static std::array<uint8_t, 32> derive_key(const std::string &pass, const Meta &m)
{
    require(pass.size() <= static_cast<size_t>(INT_MAX), "password exceeds supported length");
    std::array<uint8_t, 32> key{};
    bool ok = false;
    require(m.kdfAlg == 1, "RES v3 supports Argon2id only");
    ok = derive_argon2(pass, m.salt.data(), m.p1, m.p2, m.p3, key.data());
    require(ok, "key derivation failed (Argon2id runtime unavailable or invalid KDF parameters)");
    return key;
}
static std::array<uint8_t, 32> hkdf_key(const std::array<uint8_t, 32> &master,
                                        const std::array<uint8_t, 16> &salt,
                                        const std::string &label)
{
    std::array<uint8_t, 32> out{};
    EVP_PKEY_CTX *raw = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    require(raw != nullptr, "HKDF context allocation failed");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(raw, EVP_PKEY_CTX_free);
    require(EVP_PKEY_derive_init(ctx.get()) > 0, "HKDF init failed");
    require(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0, "HKDF digest setup failed");
    require(EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt.data(), static_cast<int>(salt.size())) > 0, "HKDF salt setup failed");
    require(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), master.data(), static_cast<int>(master.size())) > 0, "HKDF key setup failed");
    require(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), reinterpret_cast<const unsigned char *>(label.data()), static_cast<int>(label.size())) > 0, "HKDF info setup failed");
    size_t n = out.size();
    require(EVP_PKEY_derive(ctx.get(), out.data(), &n) > 0 && n == out.size(), "HKDF derive failed");
    return out;
}

static std::array<uint8_t, 12> frame_iv(const Meta &m, uint64_t idx)
{
    std::array<uint8_t, 12> iv{};
    if (m.version >= 3)
    {
        std::copy(m.frameNoncePrefix.begin(), m.frameNoncePrefix.end(), iv.begin());
        for (int i = 0; i < 8; i++)
            iv[static_cast<size_t>(4 + i)] = static_cast<uint8_t>(idx >> (8 * i));
    }
    else
    {
        std::copy_n(m.salt.begin(), 12, iv.begin());
        for (int i = 0; i < 8; i++)
            iv[static_cast<size_t>(i)] ^= static_cast<uint8_t>(idx >> (8 * i));
    }
    return iv;
}
static Bytes frame_aad(const Meta &m, uint64_t idx, uint64_t decOff)
{
    Bytes aad;
    if (m.version >= 3)
    {
        const char tag[] = "RES3-FRAME";
        aad.insert(aad.end(), tag, tag + sizeof(tag) - 1);
        for (int i = 0; i < 8; i++)
            aad.push_back(static_cast<uint8_t>(idx >> (8 * i)));
        for (int i = 0; i < 8; i++)
            aad.push_back(static_cast<uint8_t>(decOff >> (8 * i)));
        for (int i = 0; i < 4; i++)
            aad.push_back(static_cast<uint8_t>(m.frameSize >> (8 * i)));
        for (int i = 0; i < 8; i++)
            aad.push_back(static_cast<uint8_t>(m.totalPlainSize >> (8 * i)));
        for (int i = 0; i < 8; i++)
            aad.push_back(static_cast<uint8_t>(m.frameCount >> (8 * i)));
    }
    return aad;
}
static Bytes aes_gcm_encrypt(const Bytes &in, const std::array<uint8_t, 32> &key,
                             const std::array<uint8_t, 12> &iv, const Bytes &aad)
{
    EVP_CIPHER_CTX *raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "cipher context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> c(raw, EVP_CIPHER_CTX_free);
    require(EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1, "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1, "AES-GCM IV setup failed");
    require(EVP_EncryptInit_ex(c.get(), nullptr, nullptr, key.data(), iv.data()) == 1, "AES-GCM key setup failed");
    int n = 0;
    if (!aad.empty())
        require(EVP_EncryptUpdate(c.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) == 1, "AES-GCM AAD failed");
    Bytes out(in.size() + 16);
    int total = 0;
    if (!in.empty())
    {
        require(EVP_EncryptUpdate(c.get(), out.data(), &n, in.data(), static_cast<int>(in.size())) == 1, "AES-GCM encrypt failed");
        total = n;
    }
    require(EVP_EncryptFinal_ex(c.get(), out.data() + total, &n) == 1, "AES-GCM final failed");
    total += n;
    out.resize(static_cast<size_t>(total) + 16);
    require(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + total) == 1, "AES-GCM tag failed");
    return out;
}
static Bytes aes_gcm_decrypt(const Bytes &in, const std::array<uint8_t, 32> &key,
                             const std::array<uint8_t, 12> &iv, const Bytes &aad,
                             const std::string &failureMessage)
{
    require(in.size() >= 16, "encrypted data too short");
    const size_t clen = in.size() - 16;
    EVP_CIPHER_CTX *raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "cipher context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> c(raw, EVP_CIPHER_CTX_free);
    require(EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1, "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1, "AES-GCM IV setup failed");
    require(EVP_DecryptInit_ex(c.get(), nullptr, nullptr, key.data(), iv.data()) == 1, "AES-GCM key setup failed");
    int n = 0;
    if (!aad.empty())
        require(EVP_DecryptUpdate(c.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) == 1, "AES-GCM AAD failed");
    Bytes out(clen + 16);
    int total = 0;
    if (clen)
    {
        require(EVP_DecryptUpdate(c.get(), out.data(), &n, in.data(), static_cast<int>(clen)) == 1, "AES-GCM decrypt failed");
        total = n;
    }
    require(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t *>(in.data() + clen)) == 1, "AES-GCM tag setup failed");
    int final = EVP_DecryptFinal_ex(c.get(), out.data() + total, &n);
    require(final == 1, failureMessage);
    total += n;
    out.resize(static_cast<size_t>(total));
    return out;
}
static Bytes encrypt_frame(const Bytes &in, const std::array<uint8_t, 32> &key, const Meta &m, uint64_t idx, uint64_t decOff)
{
    return aes_gcm_encrypt(in, key, frame_iv(m, idx), frame_aad(m, idx, decOff));
}
static Bytes decrypt_frame(const Bytes &in, const std::array<uint8_t, 32> &key, const Meta &m, uint64_t idx, uint64_t decOff)
{
    return aes_gcm_decrypt(in, key, frame_iv(m, idx), frame_aad(m, idx, decOff),
                           "GCM tag verification failed (wrong password or corrupted frame)");
}

static std::array<size_t, 4> salt_positions(const std::array<uint8_t, 16> &seed, size_t vaultSize)
{
    std::array<size_t, 4> positions{};
    std::vector<std::pair<size_t, size_t>> occupied;
    for (size_t i = 0; i < 4; i++)
    {
        bool placed = false;
        for (uint32_t counter = 0; counter < 100000 && !placed; counter++)
        {
            std::array<uint8_t, 24> input{};
            std::copy(seed.begin(), seed.end(), input.begin());
            for (int j = 0; j < 4; j++)
            {
                input[16 + static_cast<size_t>(j)] = static_cast<uint8_t>(i >> (8 * j));
                input[20 + static_cast<size_t>(j)] = static_cast<uint8_t>(counter >> (8 * j));
            }
            std::array<uint8_t, 32> digest{};
            unsigned int n = 0;
            require(EVP_Digest(input.data(), input.size(), digest.data(), &n, EVP_sha256(), nullptr) == 1 && n == 32, "SaltVault position derivation failed");
            size_t pos = static_cast<size_t>((static_cast<uint32_t>(digest[0]) |
                                              (static_cast<uint32_t>(digest[1]) << 8) | (static_cast<uint32_t>(digest[2]) << 16) |
                                              (static_cast<uint32_t>(digest[3]) << 24)) %
                                             static_cast<uint32_t>(vaultSize - 3));
            bool overlap = false;
            for (const auto &r : occupied)
                if (pos < r.second && pos + 4 > r.first)
                    overlap = true;
            if (!overlap)
            {
                positions[i] = pos;
                occupied.emplace_back(pos, pos + 4);
                placed = true;
            }
        }
        require(placed, "unable to derive non-overlapping SaltVault positions");
    }
    return positions;
}
static Bytes make_salt_vault(const std::array<uint8_t, 16> &salt, Meta &m)
{
    m.saltVaultSize = 256;
    require(RAND_bytes(m.saltLayoutSeed.data(), static_cast<int>(m.saltLayoutSeed.size())) == 1, "SaltVault layout seed generation failed");
    Bytes vault(m.saltVaultSize);
    require(RAND_bytes(vault.data(), static_cast<int>(vault.size())) == 1, "SaltVault random padding generation failed");
    auto positions = salt_positions(m.saltLayoutSeed, vault.size());
    for (size_t i = 0; i < 4; i++)
        std::copy_n(salt.begin() + static_cast<std::ptrdiff_t>(i * 4), 4, vault.begin() + static_cast<std::ptrdiff_t>(positions[i]));
    return vault;
}
static std::array<uint8_t, 16> read_salt_vault(const Bytes &vault, const Meta &m)
{
    require(vault.size() == 256 && m.saltVaultSize == 256, "invalid v3 SaltVault size");
    std::array<uint8_t, 16> salt{};
    auto positions = salt_positions(m.saltLayoutSeed, vault.size());
    for (size_t i = 0; i < 4; i++)
        std::copy_n(vault.begin() + static_cast<std::ptrdiff_t>(positions[i]), 4, salt.begin() + static_cast<std::ptrdiff_t>(i * 4));
    return salt;
}
static Bytes mapping_aad(const Meta &m)
{
    Bytes aad;
    const char tag[] = "RES3-MAPPING";
    aad.insert(aad.end(), tag, tag + sizeof(tag) - 1);
    for (int i = 0; i < 8; i++)
        aad.push_back(static_cast<uint8_t>(m.totalPlainSize >> (8 * i)));
    for (int i = 0; i < 8; i++)
        aad.push_back(static_cast<uint8_t>(m.mappingPlainSize >> (8 * i)));
    for (int i = 0; i < 8; i++)
        aad.push_back(static_cast<uint8_t>(m.frameCount >> (8 * i)));
    for (int i = 0; i < 8; i++)
        aad.push_back(static_cast<uint8_t>(m.frameTableOff >> (8 * i)));
    for (int i = 0; i < 8; i++)
        aad.push_back(static_cast<uint8_t>(m.mappingOff >> (8 * i)));
    for (int i = 0; i < 8; i++)
        aad.push_back(static_cast<uint8_t>(m.mappingSize >> (8 * i)));
    return aad;
}

struct Package
{
    std::unique_ptr<VolumeStream> stream;
    Meta meta;
    uint64_t metaStart = 8, dataStart = 0;
    std::vector<Frame> frames;
    std::vector<Entry> entries;
    uint64_t totalPlain = 0;
    std::optional<std::array<uint8_t, 32>> masterKey;
    Bytes signatureBlock;
    void read(uint64_t off, void *p, size_t n) const { stream->readAt(off, p, n); }
    template <class T>
    T scalar(uint64_t off) const
    {
        std::array<uint8_t, sizeof(T)> b{};
        read(off, b.data(), b.size());
        uint64_t v = 0;
        for (size_t i = 0; i < b.size(); i++)
            v |= static_cast<uint64_t>(b[i]) << (8 * i);
        return static_cast<T>(v);
    }
    Bytes bytes(uint64_t off, size_t n) const
    {
        Bytes b(n);
        if (n)
            read(off, b.data(), n);
        return b;
    }
};
static void parse_mapping_entries(Package &p, const Bytes &mapping)
{
    uint64_t cur = 0, end = mapping.size(), logical = 0;
    std::string previousPath;
    auto read16 = [&](uint64_t off)
    { require(off+2<=end,"truncated mapping entry"); return static_cast<uint16_t>(mapping[static_cast<size_t>(off)] | (static_cast<uint16_t>(mapping[static_cast<size_t>(off+1)])<<8)); };
    auto read64 = [&](uint64_t off)
    { require(off+8<=end,"truncated mapping entry"); uint64_t v=0; for(int i=0;i<8;i++)v|=static_cast<uint64_t>(mapping[static_cast<size_t>(off+static_cast<uint64_t>(i))])<<(8*i); return v; };
    while (cur < end)
    {
        require(end - cur >= 2, "truncated mapping entry");
        uint16_t len = read16(cur);
        cur += 2;
        require(len > 0 && static_cast<uint64_t>(len) + 20 <= end - cur, "invalid mapping path length");
        std::string path(reinterpret_cast<const char *>(mapping.data() + static_cast<std::ptrdiff_t>(cur)), len);
        cur += len;
        std::string err;
        require(validate_path(path, err), "invalid mapping path '" + path + "': " + err);
        require(previousPath.empty() || previousPath < path, "MappingTable paths must be strictly sorted and unique");
        previousPath = path;
        uint64_t sz = read64(cur);
        cur += 8;
        uint64_t lo = read64(cur);
        cur += 8;
        require(cur + 4 <= end, "truncated mapping EndMarker");
        require(mapping[static_cast<size_t>(cur)] == 0x00 && mapping[static_cast<size_t>(cur + 1)] == 0x52 && mapping[static_cast<size_t>(cur + 2)] == 0x45 && mapping[static_cast<size_t>(cur + 3)] == 0x53, "invalid mapping EndMarker");
        cur += 4;
        require(lo == logical, "Mapping LogicalOffset is not contiguous");
        Entry e;
        e.path = std::move(path);
        e.size = sz;
        e.logical = lo;
        p.entries.push_back(std::move(e));
        logical = add64(logical, sz);
    }
    require(cur == end, "MappingSize mismatch");
    p.totalPlain = logical;
}

static Package open_package(const fs::path &input, bool verifyHash = true, const std::string &password = "")
{
    Package p;
    p.stream = VolumeStream::open(input);
    require(p.stream->size() >= 8, "package too small");
    Bytes head = p.bytes(0, 8);
    require(std::memcmp(head.data(), "RES\0", 4) == 0, "invalid RES magic");
    uint32_t ml = static_cast<uint32_t>(head[4]) | (static_cast<uint32_t>(head[5]) << 8) | (static_cast<uint32_t>(head[6]) << 16) | (static_cast<uint32_t>(head[7]) << 24);
    require(ml >= 181 && ml <= 181U + UINT16_MAX && static_cast<uint64_t>(ml) <= p.stream->size() - 8, "invalid RES v3 MetaLen");
    Bytes m = p.bytes(8, ml);
    size_t q = 0;
    auto r8 = [&]()
    {require(q<m.size(),"truncated Meta");return m[q++]; };
    auto r16 = [&]()
    {uint16_t v=static_cast<uint16_t>(r8());v|=static_cast<uint16_t>(r8())<<8;return v; };
    auto r32 = [&]()
    {uint32_t v=0;for(int i=0;i<4;i++)v|=static_cast<uint32_t>(r8())<<(8*i);return v; };
    auto r64 = [&]()
    {uint64_t v=0;for(int i=0;i<8;i++)v|=static_cast<uint64_t>(r8())<<(8*i);return v; };
    p.meta.version = r16();
    p.meta.hashAlg = r8();
    p.meta.reserved = r8();
    for (auto &x : p.meta.hash)
        x = r8();
    uint16_t cl = r16();
    require(q + cl <= m.size(), "invalid copyright length");
    p.meta.copyright.assign(reinterpret_cast<const char *>(m.data() + static_cast<std::ptrdiff_t>(q)), cl);
    q += cl;
    require(valid_utf8(p.meta.copyright), "copyright text is not valid UTF-8");
    p.meta.createMs = r64();
    p.meta.compressAlg = r8();
    p.meta.frameSize = r32();
    p.meta.encAlg = r8();
    p.meta.kdfAlg = r8();
    for (auto &x : p.meta.salt)
        x = r8();
    p.meta.p1 = r32();
    p.meta.p2 = r32();
    p.meta.p3 = r32();
    p.meta.frameTableOff = r64();
    p.meta.mappingOff = r64();
    p.meta.mappingSize = r64();
    p.meta.frameCount = r64();
    require(p.meta.version == 3, "unsupported RES version; this build accepts RES v3 only");
    p.meta.flags = r32();
    p.meta.saltVaultSize = r32();
    for (auto &x : p.meta.saltLayoutSeed)
        x = r8();
    for (auto &x : p.meta.frameNoncePrefix)
        x = r8();
    for (auto &x : p.meta.mappingNonce)
        x = r8();
    p.meta.totalPlainSize = r64();
    p.meta.signatureOffset = r64();
    p.meta.signatureSize = r32();
    p.meta.mappingPlainSize = r64();
    require(q == m.size(), "v3 MetaLen does not match extension size");
    require(ml == 181U + cl, "v3 MetaLen mismatch");
    require((p.meta.flags & ~3U) == 0, "unknown v3 Meta flags");
    require(p.meta.saltVaultSize == 0 || p.meta.saltVaultSize == 256, "invalid SaltVaultSize");
    require(((p.meta.flags & 1U) != 0) == (p.meta.encAlg == 1), "v3 Mapping encryption flag must match password encryption");
    require(((p.meta.flags & 2U) != 0) == (p.meta.signatureSize == 104), "v3 signature flag/size mismatch");
    if (p.meta.signatureSize)
    {
        require(p.meta.signatureOffset <= p.stream->size() && p.meta.signatureSize == p.stream->size() - p.meta.signatureOffset, "signature block range mismatch");
        require(p.meta.signatureSize == 104, "unsupported signature block size");
        p.signatureBlock = p.bytes(p.meta.signatureOffset, p.meta.signatureSize);
        require(std::memcmp(p.signatureBlock.data(), "RESSIG3\0", 8) == 0, "invalid signature block magic");
    }
    else
    {
        require(p.meta.signatureOffset == p.stream->size(), "unsigned v3 SignatureOffset must equal EOF");
    }
    require(p.meta.hashAlg == 2, "RES v3 requires SHA-256 integrity");
    require(p.meta.reserved == 0, "Reserved must be zero");
    require(p.meta.compressAlg == 1, "unsupported compression algorithm");
    require(p.meta.frameSize >= 65536 && p.meta.frameSize <= 67108864 && (p.meta.frameSize & (p.meta.frameSize - 1)) == 0, "invalid FrameSize");
    require(p.meta.encAlg <= 1, "unsupported EncryptionAlg");
    if (p.meta.encAlg == 0)
    {
        require(p.meta.kdfAlg == 0 && p.meta.p1 == 0 && p.meta.p2 == 0 && p.meta.p3 == 0, "unencrypted package has nonzero KDF parameters");
        require(std::all_of(p.meta.salt.begin(), p.meta.salt.end(), [](uint8_t x)
                            { return x == 0; }),
                "unencrypted package has nonzero base salt");
    }
    else
    {
        require(p.meta.kdfAlg == 1, "RES v3 supports Argon2id only");
        require(p.meta.p1 >= 1 && p.meta.p1 <= 20 && p.meta.p2 >= 8192 && p.meta.p2 <= 262144 && p.meta.p3 > 0 && p.meta.p3 <= 64 && p.meta.p2 >= 8 * p.meta.p3, "Argon2id parameters exceed v3 safe limits");
    }
    p.dataStart = 8 + ml;
    if (p.meta.saltVaultSize)
    {
        require(p.dataStart <= p.stream->size() && p.meta.saltVaultSize <= p.stream->size() - p.dataStart, "SaltVault outside package");
        Bytes vault = p.bytes(p.dataStart, p.meta.saltVaultSize);
        p.meta.salt = read_salt_vault(vault, p.meta);
        p.dataStart += p.meta.saltVaultSize;
    }
    else if (p.meta.encAlg)
        throw Error("encrypted v3 archive is missing SaltVault");
    if (p.meta.encAlg)
    {
        require(p.meta.saltVaultSize == 256, "encrypted v3 archive requires 256-byte SaltVault");
        const size_t saltFieldOffset = 53U + cl;
        require(std::all_of(m.begin() + static_cast<std::ptrdiff_t>(saltFieldOffset), m.begin() + static_cast<std::ptrdiff_t>(saltFieldOffset + 16), [](uint8_t x)
                            { return x == 0; }),
                "v3 base KdfSalt field must be zero; use SaltVault");
        require(std::any_of(p.meta.salt.begin(), p.meta.salt.end(), [](uint8_t x)
                            { return x != 0; }),
                "reconstructed KDF salt is zero");
        require(std::any_of(p.meta.frameNoncePrefix.begin(), p.meta.frameNoncePrefix.end(), [](uint8_t x)
                            { return x != 0; }),
                "FrameNoncePrefix must not be all zero");
        require(std::any_of(p.meta.mappingNonce.begin(), p.meta.mappingNonce.end(), [](uint8_t x)
                            { return x != 0; }),
                "MappingNonce must not be all zero");
    }
    if (!p.meta.encAlg)
    {
        require(p.meta.saltVaultSize == 0, "unencrypted v3 archive must not contain SaltVault");
        require(std::all_of(p.meta.saltLayoutSeed.begin(), p.meta.saltLayoutSeed.end(), [](uint8_t x)
                            { return x == 0; }),
                "unencrypted v3 archive has SaltVault seed");
        require(std::all_of(p.meta.frameNoncePrefix.begin(), p.meta.frameNoncePrefix.end(), [](uint8_t x)
                            { return x == 0; }),
                "unencrypted v3 archive has frame nonce prefix");
        require(std::all_of(p.meta.mappingNonce.begin(), p.meta.mappingNonce.end(), [](uint8_t x)
                            { return x == 0; }),
                "unencrypted v3 archive has mapping nonce");
    }
    uint64_t hashEnd = p.meta.signatureOffset;
    require(hashEnd >= 12 && hashEnd <= p.stream->size(), "invalid hash coverage range");
    if (verifyHash)
    {
        Bytes stored = p.bytes(12, 32);
        EVP_MD_CTX *raw = EVP_MD_CTX_new();
        require(raw != nullptr, "hash context allocation failed");
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
        require(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "hash init failed");
        std::array<uint8_t, 65536> buf{};
        uint64_t pos = 12;
        while (pos < hashEnd)
        {
            size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), hashEnd - pos));
            p.read(pos, buf.data(), n);
            uint64_t a = pos, z = pos + n;
            if (a < 44 && z > 12)
            {
                size_t x = static_cast<size_t>(std::max<uint64_t>(a, 12) - a), y = static_cast<size_t>(std::min<uint64_t>(z, 44) - a);
                std::fill(buf.begin() + static_cast<std::ptrdiff_t>(x), buf.begin() + static_cast<std::ptrdiff_t>(y), 0);
            }
            require(EVP_DigestUpdate(ctx.get(), buf.data(), n) == 1, "hash update failed");
            pos += n;
        }
        std::array<uint8_t, EVP_MAX_MD_SIZE> digest{};
        unsigned int dn = 0;
        require(EVP_DigestFinal_ex(ctx.get(), digest.data(), &dn) == 1, "hash final failed");
        require(dn == 32 && CRYPTO_memcmp(digest.data(), stored.data(), 32) == 0, "SHA-256 hash mismatch");
    }
    require(p.meta.frameTableOff >= p.dataStart && p.meta.frameTableOff <= p.stream->size(), "FrameTableOffset out of range");
    require(p.meta.frameCount <= (p.stream->size() - p.meta.frameTableOff) / 24, "FrameCount exceeds available frame table space");
    require(p.meta.frameCount <= SIZE_MAX && p.meta.frameCount <= 10000000ULL, "too many frames (reader safety limit: 10,000,000)");
    p.frames.reserve(static_cast<size_t>(p.meta.frameCount));
    uint64_t expectedDec = 0, expectedComp = p.dataStart;
    for (uint64_t i = 0; i < p.meta.frameCount; i++)
    {
        uint64_t off = p.meta.frameTableOff + i * 24;
        Frame f{p.scalar<uint64_t>(off), p.scalar<uint64_t>(off + 8), p.scalar<uint64_t>(off + 16)};
        require(f.compOff == expectedComp, "non-contiguous CompressedOffset at frame " + std::to_string(i));
        require(f.decOff == expectedDec, "non-contiguous DecompressedOffset at frame " + std::to_string(i));
        const uint64_t maxCompressed = static_cast<uint64_t>(ZSTD_compressBound(p.meta.frameSize)) + (p.meta.encAlg ? 16ULL : 0ULL);
        require(f.compSize > 0 && f.compSize <= maxCompressed && f.compOff <= p.meta.frameTableOff && f.compSize <= p.meta.frameTableOff - f.compOff, "frame compressed range invalid");
        expectedComp = add64(f.compOff, f.compSize);
        require(expectedDec <= p.meta.totalPlainSize, "frame decompressed offset exceeds total size");
        expectedDec = add64(expectedDec, std::min<uint64_t>(p.meta.frameSize, p.meta.totalPlainSize - expectedDec));
        p.frames.push_back(f);
    }
    require(expectedComp == p.meta.frameTableOff, "frame data does not end at FrameTableOffset");
    const uint64_t frameTableEnd = add64(p.meta.frameTableOff, p.meta.frameCount * 24);
    require(p.meta.mappingOff == frameTableEnd, "v3 MappingOffset must immediately follow FrameTable");
    require(p.meta.mappingOff >= frameTableEnd && p.meta.mappingOff <= p.stream->size(), "MappingOffset out of range");
    require(p.meta.mappingSize <= p.stream->size() - p.meta.mappingOff, "MappingSize out of range");
    uint64_t mappingEnd = add64(p.meta.mappingOff, p.meta.mappingSize);
    require(mappingEnd == hashEnd, "v3 MappingTable must end at signature offset / EOF");
    require(p.meta.mappingSize <= SIZE_MAX && p.meta.mappingSize <= 512ULL * 1024 * 1024 && p.meta.mappingPlainSize <= 512ULL * 1024 * 1024, "MappingTable exceeds 512 MiB parser safety limit");
    Bytes mapping = p.bytes(p.meta.mappingOff, static_cast<size_t>(p.meta.mappingSize));
    if (p.meta.flags & 1U)
    {
        require(p.meta.mappingPlainSize <= UINT64_MAX - 16 && p.meta.mappingSize == p.meta.mappingPlainSize + 16, "encrypted MappingSize mismatch");
        if (!password.empty())
        {
            p.masterKey = derive_key(password, p.meta);
            auto mapKey = hkdf_key(*p.masterKey, p.meta.salt, "RES3/mapping-encryption");
            mapping = aes_gcm_decrypt(mapping, mapKey, p.meta.mappingNonce, mapping_aad(p.meta), "MappingTable authentication failed (wrong password or corrupted metadata)");
            OPENSSL_cleanse(mapKey.data(), mapKey.size());
            require(mapping.size() == p.meta.mappingPlainSize, "decrypted MappingTable size mismatch");
        }
        else
        {
            p.totalPlain = p.meta.totalPlainSize;
            uint64_t expectedFrames = p.totalPlain == 0 ? 0 : 1 + (p.totalPlain - 1) / p.meta.frameSize;
            require(expectedFrames == p.meta.frameCount, "FrameCount does not match TotalPlainSize");
            return p;
        }
    }
    else
    {
        require(p.meta.mappingSize == p.meta.mappingPlainSize, "plaintext MappingSize mismatch");
    }
    parse_mapping_entries(p, mapping);
    require(p.totalPlain == p.meta.totalPlainSize, "TotalPlainSize does not match MappingTable");
    uint64_t expectedFrames = p.totalPlain == 0 ? 0 : 1 + (p.totalPlain - 1) / p.meta.frameSize;
    require(expectedFrames == p.meta.frameCount, "FrameCount does not match Mapping Table total size");
    uint64_t dec = 0;
    for (size_t i = 0; i < p.frames.size(); i++)
    {
        require(p.frames[i].decOff == dec, "frame decompressed offset mismatch");
        dec += std::min<uint64_t>(p.meta.frameSize, p.totalPlain - dec);
    }
    return p;
}

static void write_meta_v3(std::ostream &o, const Meta &m)
{
    put16(o, 3);
    put8(o, m.hashAlg);
    put8(o, m.reserved);
    write_all(o, m.hash.data(), m.hash.size());
    put16(o, static_cast<uint16_t>(m.copyright.size()));
    write_all(o, m.copyright.data(), m.copyright.size());
    put64(o, m.createMs);
    put8(o, m.compressAlg);
    put32(o, m.frameSize);
    put8(o, m.encAlg);
    put8(o, m.kdfAlg);
    std::array<uint8_t, 16> zeroSalt{};
    write_all(o, zeroSalt.data(), zeroSalt.size());
    put32(o, m.p1);
    put32(o, m.p2);
    put32(o, m.p3);
    put64(o, m.frameTableOff);
    put64(o, m.mappingOff);
    put64(o, m.mappingSize);
    put64(o, m.frameCount);
    put32(o, m.flags);
    put32(o, m.saltVaultSize);
    write_all(o, m.saltLayoutSeed.data(), m.saltLayoutSeed.size());
    write_all(o, m.frameNoncePrefix.data(), m.frameNoncePrefix.size());
    write_all(o, m.mappingNonce.data(), m.mappingNonce.size());
    put64(o, m.totalPlainSize);
    put64(o, m.signatureOffset);
    put32(o, m.signatureSize);
    put64(o, m.mappingPlainSize);
}

static std::array<uint8_t, 32> sha256_package_prefix(const Package &p, uint64_t end)
{
    EVP_MD_CTX *raw = EVP_MD_CTX_new();
    require(raw != nullptr, "signature digest context allocation failed");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    require(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "signature digest init failed");
    std::array<uint8_t, 65536> buf{};
    uint64_t pos = 0;
    while (pos < end)
    {
        size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), end - pos));
        p.read(pos, buf.data(), n);
        require(EVP_DigestUpdate(ctx.get(), buf.data(), n) == 1, "signature digest update failed");
        pos += n;
    }
    std::array<uint8_t, 32> digest{};
    unsigned int n = 0;
    require(EVP_DigestFinal_ex(ctx.get(), digest.data(), &n) == 1 && n == 32, "signature digest final failed");
    return digest;
}
static void verify_signature(const Package &p, const fs::path &publicKeyPath, bool requireSignature)
{
    const bool signedArchive = p.meta.signatureSize == 104;
    if (!signedArchive)
    {
        require(!requireSignature, "archive is unsigned; --require-signature rejects it");
        return;
    }
    require(!publicKeyPath.empty(), "signed archive requires an external trusted --public-key for identity verification");
    auto key = load_public_key(publicKeyPath);
    auto fingerprint = public_key_fingerprint(key.get());
    require(CRYPTO_memcmp(fingerprint.data(), p.signatureBlock.data() + 8, 32) == 0, "trusted public key fingerprint does not match archive signer");
    auto digest = sha256_package_prefix(p, p.meta.signatureOffset);
    EVP_MD_CTX *raw = EVP_MD_CTX_new();
    require(raw != nullptr, "signature verification context allocation failed");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(raw, EVP_MD_CTX_free);
    require(EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1, "Ed25519 verify init failed");
    Bytes message = signature_message(digest);
    int ok = EVP_DigestVerify(ctx.get(), p.signatureBlock.data() + 40, 64, message.data(), message.size());
    require(ok == 1, "Ed25519 signature verification failed");
}
static void keygen_command(int argc, char **argv)
{
    require(argc >= 4, "usage: res keygen <private.pem> <public.pem> [--passphrase-env VAR]");
    std::string passphrase;
    for (int i = 4; i < argc; i++)
    {
        std::string a = argv[i];
        if (a == "--passphrase-env")
        {
            require(passphrase.empty(), "passphrase source already set");
            require(i + 1 < argc, "missing passphrase environment variable");
            passphrase = password_from_environment(argv[++i]);
        }
        else
            throw Error("unknown option: " + a);
    }
    EVP_PKEY_CTX *raw = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    require(raw != nullptr, "Ed25519 keygen context allocation failed");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(raw, EVP_PKEY_CTX_free);
    require(EVP_PKEY_keygen_init(ctx.get()) == 1, "Ed25519 keygen init failed");
    EVP_PKEY *generated = nullptr;
    require(EVP_PKEY_keygen(ctx.get(), &generated) == 1 && generated != nullptr, "Ed25519 key generation failed");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(generated, EVP_PKEY_free);
    auto priv = open_key_bio(fs::u8path(argv[2]), "wb");
    const EVP_CIPHER *cipher = passphrase.empty() ? nullptr : EVP_aes_256_cbc();
    unsigned char *pass = passphrase.empty() ? nullptr : reinterpret_cast<unsigned char *>(passphrase.data());
    int passLen = static_cast<int>(passphrase.size());
    require((passphrase.empty()
                 ? PEM_write_bio_PrivateKey(priv.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr)
                 : PEM_write_bio_PKCS8PrivateKey(priv.get(), key.get(), cipher, reinterpret_cast<const char *>(pass), passLen, nullptr, nullptr)) == 1,
            "cannot write private key PEM");
    auto pub = open_key_bio(fs::u8path(argv[3]), "wb");
    require(PEM_write_bio_PUBKEY(pub.get(), key.get()) == 1, "cannot write public key PEM");
#ifndef _WIN32
    std::error_code ec;
    fs::permissions(fs::u8path(argv[2]), fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
#endif
    if (!passphrase.empty())
        OPENSSL_cleanse(passphrase.data(), passphrase.size());
    std::cout << "Generated Ed25519 key pair" << (cipher ? " with encrypted private key" : "") << ". Keep the private key secret; distribute the public key through a trusted channel.\n";
}

static void copy_stream(std::istream &in, std::ostream &out, uint64_t n)
{
    std::array<char, 1 << 16> b{};
    while (n)
    {
        size_t k = static_cast<size_t>(std::min<uint64_t>(b.size(), n));
        in.read(b.data(), static_cast<std::streamsize>(k));
        require(static_cast<size_t>(in.gcount()) == k, "source stream truncated");
        out.write(b.data(), static_cast<std::streamsize>(k));
        require(out.good(), "output write failed");
        disk_io_checkpoint();
        n -= k;
    }
}
static void split_volumes(const fs::path &temp, const fs::path &output, uint64_t volumeSize)
{
    uint64_t total = get_file_size(temp);
    if (volumeSize == 0 || total <= volumeSize)
    {
        fs::path dest = output;
        if (dest.extension() == ".001")
            dest = dest.parent_path() / (dest.stem().stem().string() + ".res");
        std::error_code ec;
        fs::rename(temp, dest, ec);
        if (ec)
        {
            fs::copy_file(temp, dest, fs::copy_options::overwrite_existing);
            fs::remove(temp);
        }
        return;
    }
    uint64_t count = 1 + (total - 1) / volumeSize;
    require(count <= 999, "volume count exceeds 999");
    std::ifstream in(temp, std::ios::binary);
    require(in.good(), "cannot open temporary package");
    std::string base = utf8_path(output);
    if (base.size() >= 8 && base.substr(base.size() - 8) == ".res.001")
        base.resize(base.size() - 8);
    else if (base.size() >= 4 && base.substr(base.size() - 4) == ".res")
        base.resize(base.size() - 4);
    else if (base.size() >= 4 && base.substr(base.size() - 4) == ".001")
        base.resize(base.size() - 4);
    for (uint64_t i = 1; i <= count; i++)
    {
        char suffix[32];
        std::snprintf(suffix, sizeof(suffix), ".res.%03llu", static_cast<unsigned long long>(i));
        fs::path dst = fs::u8path(base + suffix);
        std::ofstream out(dst, std::ios::binary | std::ios::trunc);
        require(out.good(), "cannot create volume: " + dst.string());
        uint64_t n = std::min<uint64_t>(volumeSize, total - (i - 1) * volumeSize);
        copy_stream(in, out, n);
        out.close();
        require(out.good(), "volume close failed");
    }
    in.close();
    fs::remove(temp);
}

static std::vector<Entry> collect_entries(const fs::path &input)
{
    std::vector<Entry> es;
    if (fs::is_directory(input))
    {
        for (auto it = fs::recursive_directory_iterator(input); it != fs::recursive_directory_iterator(); ++it)
        {
            if (!it->is_regular_file())
                continue;
            Entry e;
            e.source = it->path();
            e.size = get_file_size(e.source);
            auto rel = fs::relative(e.source, input);
            e.path = normalize_pack_path(utf8_path(rel));
            es.push_back(std::move(e));
        }
    }
    else
    {
        std::ifstream mf(input, std::ios::binary);
        require(mf.good(), "cannot open manifest: " + input.string());
        std::string line;
        size_t ln = 0;
        while (std::getline(mf, line))
        {
            ++ln;
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.empty() || line[0] == '#')
                continue;
            auto bar = line.find('|');
            require(bar != std::string::npos, "manifest line " + std::to_string(ln) + " must be source|/pack/path");
            std::string src = line.substr(0, bar), path = line.substr(bar + 1);
            Entry e;
            e.source = fs::u8path(src);
            require(fs::is_regular_file(e.source), "manifest source is not a file at line " + std::to_string(ln) + ": " + src);
            e.path = path;
            e.size = get_file_size(e.source);
            std::string err;
            bool pathOk = validate_path(e.path, err);
            require(pathOk, "manifest invalid path at line " + std::to_string(ln) + ": " + err);
            es.push_back(std::move(e));
        }
    }
    std::sort(es.begin(), es.end(), [](const Entry &a, const Entry &b)
              { return a.path < b.path; });
    for (size_t i = 1; i < es.size(); i++)
        require(es[i - 1].path != es[i].path, "duplicate pack path: " + es[i].path);
    for (auto &e : es)
    {
        if (e.path.size() > UINT16_MAX)
            throw Error("pack path exceeds U16 length: " + e.path);
    }
    return es;
}

static fs::path temp_name(const std::string &tag)
{
    auto n = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    return fs::temp_directory_path() / ("resv3_" + tag + "_" + std::to_string(n) + ".tmp");
}
static void append_u16(Bytes &b, uint16_t v)
{
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
static void append_u64(Bytes &b, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
static Bytes serialize_mapping(const std::vector<Entry> &entries)
{
    Bytes out;
    for (const auto &e : entries)
    {
        append_u16(out, static_cast<uint16_t>(e.path.size()));
        out.insert(out.end(), e.path.begin(), e.path.end());
        append_u64(out, e.size);
        append_u64(out, e.logical);
        out.push_back(0x00);
        out.push_back(0x52);
        out.push_back(0x45);
        out.push_back(0x53);
    }
    return out;
}
static void cleanse_string(std::string &value)
{
    if (!value.empty())
        OPENSSL_cleanse(value.data(), value.size());
    value.clear();
}
static std::string password_from_environment(const std::string &name)
{
    require(!name.empty(), "password environment variable name is empty");
    const char *value = std::getenv(name.c_str());
    require(value != nullptr, "password environment variable is not set: " + name);
    std::string password(value);
    require(!password.empty(), "password environment variable is empty: " + name);
    return password;
}
static void pack_command(int argc, char **argv)
{
    require(argc >= 3, "usage: res pack <input> [output] [options]");
    fs::path input = fs::u8path(argv[2]);
    int i = 3;
    fs::path output;
    if (i < argc && std::string(argv[i]).rfind("--", 0) != 0)
        output = fs::u8path(argv[i++]);
    else
        output = fs::u8path(utf8_path(input.filename()) + ".res");
    uint64_t volumeSize = DEFAULT_VOLUME, frameSize = DEFAULT_FRAME;
    double diskUsageLimit = 90.0;
    int level = 12;
    size_t jobs = std::min<size_t>(64, std::max(1u, std::thread::hardware_concurrency()));
    uint32_t argonMemory = 65536, argonTime = 3, argonParallelism = 1;
    std::string password, copyright(std::string(4, '\0')), signKeyPath, signKeyPassphrase;
    bool noHash = false;
    while (i < argc)
    {
        std::string a = argv[i++];
        auto val = [&]()
        {require(i<argc,"missing value for "+a);return std::string(argv[i++]); };
        auto val32 = [&]()
        {std::string v=val();unsigned long long n=std::stoull(v);require(n<=UINT32_MAX,"value exceeds U32 for "+a);return static_cast<uint32_t>(n); };
        if (a == "--volume-size")
            volumeSize = std::stoull(val());
        else if (a == "--fast")
            level = 3;
        else if (a == "--best")
            level = 12;
        else if (a == "--password")
        {
            require(password.empty(), "use only one password source");
            password = val();
            require(!password.empty(), "password must not be empty");
        }
        else if (a == "--password-env")
        {
            require(password.empty(), "use only one password source");
            password = password_from_environment(val());
        }
        else if (a == "--argon2-memory")
            argonMemory = val32();
        else if (a == "--argon2-time")
            argonTime = val32();
        else if (a == "--argon2-parallelism")
            argonParallelism = val32();
        else if (a == "--sign-key")
            signKeyPath = val();
        else if (a == "--sign-key-passphrase-env")
            signKeyPassphrase = password_from_environment(val());
        else if (a == "--copyright")
            copyright = val();
        else if (a == "--frame-size")
            frameSize = std::stoull(val());
        else if (a == "--disk-usage")
            diskUsageLimit = std::stod(val());
        else if (a == "--jobs")
            jobs = static_cast<size_t>(std::stoull(val()));
        else if (a == "--no-hash")
            noHash = true;
        else
            throw Error("unknown option: " + a);
    }
    require(!noHash, "--no-hash is incompatible with mandatory SHA-256 integrity");
    require(copyright.size() <= UINT16_MAX, "copyright text exceeds U16 length");
    require(valid_utf8(copyright), "copyright text is not valid UTF-8");
    require(frameSize >= 65536 && frameSize <= 67108864 && (frameSize & (frameSize - 1)) == 0, "FrameSize must be a power of two between 64 KiB and 64 MiB");
    require(level >= 1 && level <= 22, "invalid Zstd compression level");
    require(jobs > 0 && jobs <= 64, "--jobs must be between 1 and 64");
    require(diskUsageLimit >= 0.0 && diskUsageLimit <= 100.0, "--disk-usage must be between 0 and 100");
    if (!password.empty())
    {
        require(argonMemory >= 8192 && argonMemory <= 262144 && argonTime >= 1 && argonTime <= 20 && argonParallelism >= 1 && argonParallelism <= 64 && argonMemory >= 8 * argonParallelism, "Argon2id parameters outside safe limits");
    }
    else
    {
        require(argonMemory == 65536 && argonTime == 3 && argonParallelism == 1, "Argon2 parameters require --password");
    }
    require(signKeyPassphrase.empty() || !signKeyPath.empty(), "--sign-key-passphrase-env requires --sign-key");
    g_diskLimiter.setLimit(diskUsageLimit);

    std::vector<Entry> entries = collect_entries(input);
    uint64_t total = 0;
    for (auto &e : entries)
    {
        e.logical = total;
        total = add64(total, e.size);
    }
    uint64_t frameCount = total == 0 ? 0 : 1 + (total - 1) / frameSize;
    require(frameCount <= SIZE_MAX && frameCount <= 10000000ULL, "too many frames (writer safety limit: 10,000,000)");

    Meta m;
    m.version = 3;
    m.copyright = copyright;
    m.createMs = now_ms();
    m.frameSize = static_cast<uint32_t>(frameSize);
    m.frameCount = frameCount;
    m.totalPlainSize = total;
    Bytes saltVault;
    std::array<uint8_t, 32> masterKey{}, frameKey{}, mappingKey{};
    if (!password.empty())
    {
        m.encAlg = ENC_AES256_GCM;
        m.kdfAlg = 1;
        m.p1 = argonTime;
        m.p2 = argonMemory;
        m.p3 = argonParallelism;
        require(RAND_bytes(m.salt.data(), static_cast<int>(m.salt.size())) == 1, "secure random salt generation failed");
        saltVault = make_salt_vault(m.salt, m);
        require(RAND_bytes(m.frameNoncePrefix.data(), static_cast<int>(m.frameNoncePrefix.size())) == 1, "frame nonce prefix generation failed");
        require(RAND_bytes(m.mappingNonce.data(), static_cast<int>(m.mappingNonce.size())) == 1, "mapping nonce generation failed");
        masterKey = derive_key(password, m);
        cleanse_string(password);
        frameKey = hkdf_key(masterKey, m.salt, "RES3/frame-encryption");
        mappingKey = hkdf_key(masterKey, m.salt, "RES3/mapping-encryption");
        m.flags |= 1U;
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> signingKey(nullptr, EVP_PKEY_free);
    std::array<uint8_t, 32> signerFingerprint{};
    if (!signKeyPath.empty())
    {
        signingKey = load_private_key(fs::u8path(signKeyPath), signKeyPassphrase);
        signerFingerprint = public_key_fingerprint(signingKey.get());
        if (!signKeyPassphrase.empty())
            OPENSSL_cleanse(signKeyPassphrase.data(), signKeyPassphrase.size());
        m.flags |= 2U;
        m.signatureSize = 104;
    }
    fs::path logicalTmp = temp_name("logical"), compressedTmp = temp_name("compressed"), packageTmp = temp_name("package");
    try
    {
        {
            std::ofstream out(logicalTmp, std::ios::binary | std::ios::trunc);
            require(out.good(), "cannot create logical spool");
            std::array<char, 1 << 16> b{};
            for (const auto &e : entries)
            {
                std::ifstream in(e.source, std::ios::binary);
                require(in.good(), "cannot open input file: " + e.source.string());
                uint64_t left = e.size;
                while (left)
                {
                    size_t n = static_cast<size_t>(std::min<uint64_t>(b.size(), left));
                    in.read(b.data(), static_cast<std::streamsize>(n));
                    require(static_cast<size_t>(in.gcount()) == n, "input read failed: " + e.source.string());
                    out.write(b.data(), static_cast<std::streamsize>(n));
                    require(out.good(), "logical spool write failed");
                    disk_io_checkpoint();
                    left -= n;
                }
            }
        }
        const uint64_t metaLen = 181 + copyright.size();
        const uint64_t dataStart = 8 + metaLen + saltVault.size();
        std::vector<Frame> frames;
        frames.reserve(static_cast<size_t>(frameCount));
        {
            std::ifstream in(logicalTmp, std::ios::binary);
            std::ofstream out(compressedTmp, std::ios::binary | std::ios::trunc);
            require(in.good() && out.good(), "cannot create compression spool");
            struct Pending
            {
                uint64_t index;
                uint64_t decOff;
                std::future<Bytes> result;
            };
            std::deque<Pending> pending;
            uint64_t left = total, dec = 0, comp = 0, doneBytes = 0, doneFrames = 0;
            const auto compressionStarted = std::chrono::steady_clock::now();
            auto flushOne = [&]()
            {Pending task=std::move(pending.front());pending.pop_front();Bytes packed=task.result.get();Frame f;f.compOff=dataStart+comp;f.compSize=packed.size();f.decOff=task.decOff;frames.push_back(f);write_all(out,packed.data(),packed.size());comp=add64(comp,packed.size());doneFrames++;doneBytes=task.decOff+std::min<uint64_t>(frameSize,total-task.decOff);print_compression_progress(doneFrames,frameCount,doneBytes,total,compressionStarted); };
            if (frameCount == 0)
                print_compression_progress(0, 0, 0, 0, compressionStarted);
            for (uint64_t fi = 0; fi < frameCount; fi++)
            {
                size_t n = static_cast<size_t>(std::min<uint64_t>(frameSize, left));
                Bytes src(n);
                read_all(in, src.data(), n);
                uint64_t frameDec = dec;
                pending.push_back(Pending{fi, frameDec, std::async(std::launch::async, [src = std::move(src), level, &m, &frameKey, fi, frameDec]() mutable
                                                                   {
                    size_t bound=ZSTD_compressBound(src.size());Bytes packed(bound);size_t z=ZSTD_compress(packed.data(),bound,src.data(),src.size(),level);
                    require(!ZSTD_isError(z),"Zstd compression failed at frame "+std::to_string(fi)+": "+ZSTD_getErrorName(z));packed.resize(z);
                    if(m.encAlg==ENC_AES256_GCM) packed=encrypt_frame(packed,frameKey,m,fi,frameDec);
                    return packed; })});
                dec = add64(dec, n);
                left -= n;
                if (pending.size() >= jobs)
                    flushOne();
            }
            while (!pending.empty())
                flushOne();
        }
        uint64_t compressedSize = get_file_size(compressedTmp);
        m.frameTableOff = add64(dataStart, compressedSize);
        require(frameCount <= UINT64_MAX / 24, "Frame Table size overflow");
        m.mappingOff = add64(m.frameTableOff, frameCount * 24);
        Bytes mappingPlain = serialize_mapping(entries);
        require(mappingPlain.size() <= 512ULL * 1024 * 1024, "MappingTable exceeds 512 MiB writer safety limit");
        m.mappingPlainSize = mappingPlain.size();
        m.mappingSize = add64(m.mappingPlainSize, m.encAlg ? 16ULL : 0ULL);
        Bytes mappingStored = std::move(mappingPlain);
        if (m.encAlg == ENC_AES256_GCM)
            mappingStored = aes_gcm_encrypt(mappingStored, mappingKey, m.mappingNonce, mapping_aad(m));
        require(mappingStored.size() == m.mappingSize, "internal MappingTable size mismatch");
        m.signatureOffset = add64(m.mappingOff, m.mappingSize);
        {
            std::ofstream out(packageTmp, std::ios::binary | std::ios::trunc);
            require(out.good(), "cannot create package spool");
            write_all(out, "RES\0", 4);
            put32(out, static_cast<uint32_t>(metaLen));
            write_meta_v3(out, m);
            if (!saltVault.empty())
                write_all(out, saltVault.data(), saltVault.size());
            std::ifstream comp(compressedTmp, std::ios::binary);
            require(comp.good(), "cannot read compression spool");
            copy_stream(comp, out, compressedSize);
            for (const auto &f : frames)
            {
                put64(out, f.compOff);
                put64(out, f.compSize);
                put64(out, f.decOff);
            }
            if (!mappingStored.empty())
                write_all(out, mappingStored.data(), mappingStored.size());
            if (m.signatureSize)
            {
                std::array<uint8_t, 104> placeholder{};
                write_all(out, placeholder.data(), placeholder.size());
            }
            out.close();
            require(out.good(), "package close failed");
        }
        auto hash = sha256_file(packageTmp, 12, m.signatureOffset, 12, 32);
        {
            std::fstream f(packageTmp, std::ios::binary | std::ios::in | std::ios::out);
            require(f.good(), "cannot update package hash");
            f.seekp(12);
            write_all(f, hash.data(), hash.size());
        }
        if (signingKey)
        {
            auto digest = sha256_file(packageTmp, 0, m.signatureOffset, UINT64_MAX, 0);
            std::array<uint8_t, 64> signature{};
            sign_digest(signingKey.get(), digest, signature.data());
            std::array<uint8_t, 104> block{};
            std::memcpy(block.data(), "RESSIG3\0", 8);
            std::copy(signerFingerprint.begin(), signerFingerprint.end(), block.begin() + 8);
            std::copy(signature.begin(), signature.end(), block.begin() + 40);
            std::fstream f(packageTmp, std::ios::binary | std::ios::in | std::ios::out);
            require(f.good(), "cannot write signature block");
            f.seekp(static_cast<std::streamoff>(m.signatureOffset));
            write_all(f, block.data(), block.size());
            f.close();
            require(f.good(), "signature block close failed");
        }
        split_volumes(packageTmp, output, volumeSize);
        OPENSSL_cleanse(masterKey.data(), masterKey.size());
        OPENSSL_cleanse(frameKey.data(), frameKey.size());
        OPENSSL_cleanse(mappingKey.data(), mappingKey.size());
        std::cout << "Packed RES v3: " << entries.size() << " files, " << total << " bytes, " << frameCount << " frames";
        if (m.encAlg)
            std::cout << ", Argon2id + AES-256-GCM, encrypted metadata";
        if (signingKey)
            std::cout << ", Ed25519 signed";
        std::cout << ".\n";
    }
    catch (...)
    {
        std::error_code ec;
        fs::remove(logicalTmp, ec);
        fs::remove(compressedTmp, ec);
        fs::remove(packageTmp, ec);
        OPENSSL_cleanse(masterKey.data(), masterKey.size());
        OPENSSL_cleanse(frameKey.data(), frameKey.size());
        OPENSSL_cleanse(mappingKey.data(), mappingKey.size());
        throw;
    }
    std::error_code ec;
    fs::remove(logicalTmp, ec);
    fs::remove(compressedTmp, ec);
}

static void cleanse_package_key(Package &p)
{
    if (p.masterKey)
        OPENSSL_cleanse(p.masterKey->data(), p.masterKey->size());
    p.masterKey.reset();
}
static void list_command(int argc, char **argv)
{
    require(argc >= 3, "usage: res list <in.res[.001]> [--password pass|--password-env VAR] [--public-key key] [--require-signature]");
    fs::path input = fs::u8path(argv[2]);
    std::string password, publicKey;
    bool requireSig = false;
    for (int i = 3; i < argc; i++)
    {
        std::string a = argv[i];
        if (a == "--password")
        {
            require(password.empty(), "use only one password source");
            require(i + 1 < argc, "missing password");
            password = argv[++i];
        }
        else if (a == "--password-env")
        {
            require(password.empty(), "use only one password source");
            require(i + 1 < argc, "missing environment variable name");
            password = password_from_environment(argv[++i]);
        }
        else if (a == "--public-key")
        {
            require(i + 1 < argc, "missing public key");
            publicKey = argv[++i];
        }
        else if (a == "--require-signature")
            requireSig = true;
        else
            throw Error("unknown option: " + a);
    }
    Package p = open_package(input, true, password);
    const bool mappingAvailable = !((p.meta.flags & 1U)) || !password.empty();
    cleanse_string(password);
    if (!publicKey.empty() || requireSig)
        verify_signature(p, fs::u8path(publicKey), requireSig || !publicKey.empty());
    const bool signatureVerified = !publicKey.empty() && p.meta.signatureSize == 104;
    std::cout << "RES version: " << p.meta.version << "\nHash: " << "SHA-256" << " (verified)\nCompression: Zstandard\nEncryption: " << (p.meta.encAlg ? "AES-256-GCM" : "none")
              << "\nMetadata encryption: " << (((p.meta.flags & 1U)) ? "yes" : "no")
              << "\nSignature: " << (p.meta.signatureSize ? (signatureVerified ? "present (verified)" : "present (not verified)") : "none") << "\nFrame size: " << p.meta.frameSize
              << "\nFrames: " << p.meta.frameCount << "\nCreate time (UTC ms): " << p.meta.createMs << "\nCopyright: ";
    for (unsigned char c : p.meta.copyright)
    {
        if (c == 0)
            std::cout << "\\0";
        else
            std::cout << c;
    }
    std::cout << "\nTotal uncompressed size: " << p.totalPlain << "\n";
    if (!mappingAvailable)
        std::cout << "File list is encrypted; use --password to display paths and file sizes.\n";
    else
    {
        std::cout << "Files: " << p.entries.size() << "\n\nSIZE\tLOGICAL_OFFSET\tPATH\n";
        for (const auto &e : p.entries)
            std::cout << e.size << '\t' << e.logical << '\t' << e.path << '\n';
    }
    cleanse_package_key(p);
}

static std::vector<size_t> frames_for_range(const Package &p, uint64_t off, uint64_t size)
{
    std::vector<size_t> ids;
    if (size == 0)
        return ids;
    uint64_t end = add64(off, size);
    for (size_t i = 0; i < p.frames.size(); i++)
    {
        uint64_t a = p.frames[i].decOff;
        uint64_t b = add64(a, std::min<uint64_t>(p.meta.frameSize, p.totalPlain - a));
        if (a < end && b > off)
            ids.push_back(i);
    }
    return ids;
}
static Bytes decode_one(const Package &p, size_t idx, const std::optional<std::array<uint8_t, 32>> &key)
{
    const Frame &f = p.frames[idx];
    require(f.compSize <= SIZE_MAX, "frame too large for memory");
    Bytes in(static_cast<size_t>(f.compSize));
    p.read(f.compOff, in.data(), in.size());
    if (p.meta.encAlg == ENC_AES256_GCM)
    {
        require(key.has_value(), "password required");
        in = decrypt_frame(in, *key, p.meta, idx, f.decOff);
    }
    uint64_t expected = std::min<uint64_t>(p.meta.frameSize, p.totalPlain - f.decOff);
    require(expected <= SIZE_MAX, "decompressed frame too large");
    Bytes out(static_cast<size_t>(expected));
    size_t n = ZSTD_decompress(out.data(), out.size(), in.data(), in.size());
    require(!ZSTD_isError(n), "Zstd decompression failed at frame " + std::to_string(idx) + ": " + ZSTD_getErrorName(n));
    require(n == out.size(), "decompressed size mismatch at frame " + std::to_string(idx));
    return out;
}
static std::optional<std::array<uint8_t, 32>> get_key(const Package &p, const std::string &password)
{
    if (p.meta.encAlg == 0)
        return std::nullopt;
    require(!password.empty(), "this package is encrypted; provide --password");
    require(p.masterKey.has_value(), "encrypted metadata must be opened with --password");
    return hkdf_key(*p.masterKey, p.meta.salt, "RES3/frame-encryption");
}
static void extract_entry(const Package &p, const Entry &e, const fs::path &out,
                          const std::optional<std::array<uint8_t, 32>> &key, size_t jobs)
{
    auto ids = frames_for_range(p, e.logical, e.size);
    const fs::path parent = out.parent_path();
    if (!parent.empty())
    {
        std::error_code ec;
        fs::create_directories(parent, ec);
        require(!ec, "cannot create output directory '" + parent.string() + "': " + ec.message());
        require(fs::is_directory(parent, ec) && !ec, "output parent is not a directory: " + parent.string());
    }
    std::ofstream file(out, std::ios::binary | std::ios::trunc);
    require(file.good(), "cannot create output file: " + out.string());
    struct PendingFrame
    {
        size_t index;
        std::future<Bytes> result;
    };
    std::deque<PendingFrame> pending;
    auto flushOne = [&]()
    {
        PendingFrame task = std::move(pending.front());
        pending.pop_front();
        Bytes decoded = task.result.get();
        const uint64_t frameStart = p.frames[task.index].decOff;
        const uint64_t begin = std::max(e.logical, frameStart);
        const uint64_t finish = std::min(add64(e.logical, e.size), add64(frameStart, decoded.size()));
        if (finish > begin)
        {
            size_t offset = static_cast<size_t>(begin - frameStart);
            size_t count = static_cast<size_t>(finish - begin);
            write_all(file, decoded.data() + offset, count);
        }
    };
    for (size_t idx : ids)
    {
        pending.push_back(PendingFrame{idx, std::async(std::launch::async, [&p, idx, &key]()
                                                       { return decode_one(p, idx, key); })});
        if (pending.size() >= jobs)
            flushOne();
    }
    while (!pending.empty())
        flushOne();
    file.close();
    require(file.good(), "output close failed: " + out.string());
}

static void extract_command(int argc, char **argv)
{
    require(argc >= 5, "usage: res extract <in.res[.001]> <pack_path> <out_file> [--password pass|--password-env VAR] [--public-key key] [--require-signature]");
    fs::path in = fs::u8path(argv[2]);
    std::string path = argv[3];
    if (!path.empty() && path[0] != '/')
        path.insert(path.begin(), '/');
    std::string err;
    require(validate_path(path, err), "invalid pack path: " + err);
    fs::path out = fs::u8path(argv[4]);
    std::string password, publicKey;
    bool requireSig = false;
    size_t jobs = std::min<size_t>(64, std::max(1u, std::thread::hardware_concurrency()));
    for (int i = 5; i < argc; i++)
    {
        std::string a = argv[i];
        if (a == "--password")
        {
            require(password.empty(), "use only one password source");
            require(i + 1 < argc, "missing password");
            password = argv[++i];
            require(!password.empty(), "password must not be empty");
        }
        else if (a == "--password-env")
        {
            require(password.empty(), "use only one password source");
            require(i + 1 < argc, "missing environment variable name");
            password = password_from_environment(argv[++i]);
        }
        else if (a == "--jobs")
        {
            require(i + 1 < argc, "missing jobs");
            jobs = static_cast<size_t>(std::stoull(argv[++i]));
            require(jobs > 0 && jobs <= 64, "--jobs must be between 1 and 64");
        }
        else if (a == "--public-key")
        {
            require(i + 1 < argc, "missing public key");
            publicKey = argv[++i];
        }
        else if (a == "--require-signature")
            requireSig = true;
        else
            throw Error("unknown option: " + a);
    }
    Package p = open_package(in, true, password);
    if (!publicKey.empty() || requireSig)
        verify_signature(p, fs::u8path(publicKey), requireSig || !publicKey.empty());
    require(!((p.meta.flags & 1U)) || !password.empty(), "file list is encrypted; provide --password");
    auto it = std::find_if(p.entries.begin(), p.entries.end(), [&](const Entry &e)
                           { return e.path == path; });
    require(it != p.entries.end(), "file not found in package: " + path);
    auto key = get_key(p, password);
    cleanse_string(password);
    extract_entry(p, *it, out, key, jobs);
    if (key)
        OPENSSL_cleanse(const_cast<uint8_t *>(key->data()), key->size());
    cleanse_package_key(p);
    std::cout << "Extracted " << path << " -> " << out.string() << '\n';
}

static uint64_t available_memory()
{
#ifdef _WIN32
    MEMORYSTATUSEX s{};
    s.dwLength = sizeof(s);
    if (GlobalMemoryStatusEx(&s))
        return s.ullAvailPhys;
#else
    long pages = sysconf(_SC_AVPHYS_PAGES), pageSize = sysconf(_SC_PAGESIZE);
    if (pages > 0 && pageSize > 0)
        return static_cast<uint64_t>(pages) * static_cast<uint64_t>(pageSize);
#endif
    return 0;
}
static bool path_is_within(const fs::path &root, const fs::path &candidate)
{
    fs::path rel = candidate.lexically_relative(root);
    if (rel.empty())
        return candidate == root;
    if (rel.is_absolute())
        return false;
    auto first = rel.begin();
    return first != rel.end() && *first != "..";
}
static fs::path prepare_unpack_destination(const fs::path &root, const std::string &archivePath)
{
    fs::path rel = fs::u8path(archivePath.substr(1));
    std::vector<fs::path> parts;
    for (const auto &part : rel)
        parts.push_back(part);
    require(!parts.empty(), "empty output path after normalization");
    fs::path current = root;
    for (size_t i = 0; i + 1 < parts.size(); i++)
    {
        current /= parts[i];
        std::error_code ec;
        if (fs::exists(current, ec))
        {
            require(!ec && fs::is_directory(current, ec) && !ec, "output path component is not a directory: " + current.string());
        }
        else
        {
            fs::create_directory(current, ec);
            require(!ec, "cannot create output directory '" + current.string() + "': " + ec.message());
        }
        require(!fs::is_symlink(current, ec) && !ec, "refusing to traverse symlink in output path: " + current.string());
        fs::path canonical = fs::weakly_canonical(current, ec);
        require(!ec && path_is_within(root, canonical), "output path escapes destination directory: " + archivePath);
        current = canonical;
    }
    fs::path dest = current / parts.back();
    std::error_code ec;
    require(!fs::is_symlink(dest), "refusing to overwrite symlink: " + dest.string());
    if (fs::exists(dest, ec))
    {
        require(!ec && fs::is_regular_file(dest, ec) && !ec, "output destination is not a regular file: " + dest.string());
    }
    else
    {
        require(!ec, "cannot inspect output destination: " + dest.string() + ": " + ec.message());
    }
    fs::path canonical = fs::weakly_canonical(dest, ec);
    require(!ec && path_is_within(root, canonical), "output path escapes destination directory: " + archivePath);
    return dest;
}

static void unpack_command(int argc, char **argv)
{
    require(argc >= 4, "usage: res unpack <in.res[.001]> <out_dir> [--password pass|--password-env VAR] [--jobs N] [--public-key key] [--require-signature]");
    fs::path in = fs::u8path(argv[2]), outDir = fs::u8path(argv[3]);
    std::string password, publicKey;
    bool requireSig = false;
    size_t jobs = std::min<size_t>(64, std::max(1u, std::thread::hardware_concurrency()));
    for (int i = 4; i < argc; i++)
    {
        std::string a = argv[i];
        if (a == "--password")
        {
            require(password.empty(), "use only one password source");
            require(i + 1 < argc, "missing password");
            password = argv[++i];
            require(!password.empty(), "password must not be empty");
        }
        else if (a == "--password-env")
        {
            require(password.empty(), "use only one password source");
            require(i + 1 < argc, "missing environment variable name");
            password = password_from_environment(argv[++i]);
        }
        else if (a == "--jobs")
        {
            require(i + 1 < argc, "missing jobs");
            jobs = static_cast<size_t>(std::stoull(argv[++i]));
            require(jobs > 0 && jobs <= 64, "--jobs must be between 1 and 64");
        }
        else if (a == "--public-key")
        {
            require(i + 1 < argc, "missing public key");
            publicKey = argv[++i];
        }
        else if (a == "--require-signature")
            requireSig = true;
        else
            throw Error("unknown option: " + a);
    }
    Package p = open_package(in, true, password);
    if (!publicKey.empty() || requireSig)
        verify_signature(p, fs::u8path(publicKey), requireSig || !publicKey.empty());
    require(!p.entries.empty() || p.totalPlain == 0, "encrypted file list requires --password");
    auto key = get_key(p, password);
    cleanse_string(password);
    uint64_t avail = available_memory();
    if (avail > 0)
        require(p.totalPlain <= static_cast<uint64_t>(static_cast<long double>(avail) * 0.8L), "uncompressed package exceeds 80% of available memory; use 'res extract' per file");
    require(p.totalPlain <= SIZE_MAX, "uncompressed package exceeds addressable memory");
    std::vector<Bytes> decoded(p.frames.size());
    std::atomic<size_t> next{0};
    std::exception_ptr failure;
    std::mutex failureMutex;
    size_t count = std::min(jobs, std::max<size_t>(1, p.frames.size()));
    std::vector<std::thread> workers;
    workers.reserve(count);
    for (size_t t = 0; t < count; t++)
        workers.emplace_back([&]()
                             {try{for(;;){size_t idx=next.fetch_add(1);if(idx>=p.frames.size())break;decoded[idx]=decode_one(p,idx,key);}}
        catch(...){std::lock_guard<std::mutex> lock(failureMutex);if(!failure)failure=std::current_exception();} });
    for (auto &w : workers)
        w.join();
    if (failure)
        std::rethrow_exception(failure);
    fs::create_directories(outDir);
    fs::path root = fs::weakly_canonical(outDir);
    for (const auto &e : p.entries)
    {
        fs::path dest = prepare_unpack_destination(root, e.path);
        std::ofstream f(dest, std::ios::binary | std::ios::trunc);
        require(f.good(), "cannot create output file: " + dest.string());
        uint64_t left = e.size, pos = e.logical;
        while (left)
        {
            size_t idx = static_cast<size_t>(pos / p.meta.frameSize);
            uint64_t within = pos - p.frames[idx].decOff;
            size_t n = static_cast<size_t>(std::min<uint64_t>(left, decoded[idx].size() - within));
            write_all(f, decoded[idx].data() + static_cast<size_t>(within), n);
            pos += n;
            left -= n;
        }
        f.close();
        require(f.good(), "output close failed: " + dest.string());
    }
    if (key)
        OPENSSL_cleanse(const_cast<uint8_t *>(key->data()), key->size());
    cleanse_package_key(p);
    std::cout << "Unpacked " << p.entries.size() << " files using " << count << " worker(s).\n";
}
static void verify_command(int argc, char **argv)
{
    require(argc >= 3, "usage: res verify <in.res[.001]> --public-key <trusted-public.pem>");
    fs::path input = fs::u8path(argv[2]), publicKey;
    bool haveKey = false;
    for (int i = 3; i < argc; i++)
    {
        std::string a = argv[i];
        if (a == "--public-key")
        {
            require(i + 1 < argc, "missing public key");
            publicKey = fs::u8path(argv[++i]);
            haveKey = true;
        }
        else
            throw Error("unknown option: " + a);
    }
    require(haveKey, "--public-key is required for signature verification");
    Package p = open_package(input, true);
    verify_signature(p, publicKey, true);
    std::cout << "Archive SHA-256 and Ed25519 signature verified.\n";
}

static void usage()
{
    std::cout << "RES v3 standalone general-purpose archive tool\n\n"
              << "  res pack <input-dir|manifest> [output.res] [options]\n"
              << "      --password <pass> | --password-env <VAR> (Argon2id)\n"
              << "      --argon2-memory <KiB> --argon2-time <N> --argon2-parallelism <N>\n"
              << "      --sign-key <private.pem> [--sign-key-passphrase-env VAR] --volume-size <bytes> --frame-size <bytes>\n"
              << "      --fast|--best --jobs <N> --disk-usage <0..100> --copyright <text>\n"
              << "  res keygen <private.pem> <public.pem> [--passphrase-env VAR]\n"
              << "  res verify <archive.res[.001]> --public-key <trusted-public.pem>\n"
              << "  res list <archive.res[.001]> [--password pass|--password-env VAR] [--public-key key] [--require-signature]\n"
              << "  res extract <archive> <pack-path> <output> [--password pass|--password-env VAR] [--jobs N] [--public-key key] [--require-signature]\n"
              << "  res unpack <archive> <output-dir> [--password pass|--password-env VAR] [--jobs N] [--public-key key] [--require-signature]\n";
}

int main(int argc, char **argv)
{
    try
    {
#ifdef _WIN32
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        std::vector<std::string> utf8Args;
        std::vector<char *> utf8Argv;
        utf8Args.reserve(static_cast<size_t>(argc));
        utf8Argv.reserve(static_cast<size_t>(argc));
        for (int i = 0; i < argc; i++)
        {
            int wn = MultiByteToWideChar(CP_ACP, 0, argv[i], -1, nullptr, 0);
            require(wn > 0, "failed to convert command-line argument from ACP");
            std::wstring w(static_cast<size_t>(wn), L'\0');
            MultiByteToWideChar(CP_ACP, 0, argv[i], -1, w.data(), wn);
            int un = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
            require(un > 0, "failed to convert command-line argument to UTF-8");
            std::string u(static_cast<size_t>(un), '\0');
            WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, u.data(), un, nullptr, nullptr);
            u.pop_back();
            utf8Args.push_back(std::move(u));
        }
        for (auto &a : utf8Args)
        {
            utf8Argv.push_back(a.data());
        }
        argc = static_cast<int>(utf8Argv.size());
        argv = utf8Argv.data();
#endif
        if (argc < 2)
        {
            usage();
            return 2;
        }
        std::string cmd = argv[1];
        if (cmd == "pack")
            pack_command(argc, argv);
        else if (cmd == "keygen")
            keygen_command(argc, argv);
        else if (cmd == "verify")
            verify_command(argc, argv);
        else if (cmd == "list")
            list_command(argc, argv);
        else if (cmd == "extract")
            extract_command(argc, argv);
        else if (cmd == "unpack")
            unpack_command(argc, argv);
        else
        {
            usage();
            throw Error("unknown command: " + cmd);
        }
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << "res: error: " << e.what() << '\n';
        return 1;
    }
}
