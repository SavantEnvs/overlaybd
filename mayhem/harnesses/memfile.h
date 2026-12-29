// In-memory read-only photon IFile over a fuzz input (harness helper).
#pragma once
#include <photon/fs/virtual-file.h>
#include <string.h>
#include <sys/stat.h>
#include <algorithm>
#include <vector>
#include <stdint.h>

class MemFile : public photon::fs::VirtualReadOnlyFile {
public:
    MemFile(const uint8_t *d, size_t n) : buf_(d, d + n) {}
    explicit MemFile(std::vector<uint8_t> &&v) : buf_(std::move(v)) {}
    photon::fs::IFileSystem *filesystem() override { return nullptr; }
    ssize_t pread(void *b, size_t count, off_t off) override {
        if (off < 0) { errno = EINVAL; return -1; }
        if ((size_t)off >= buf_.size()) return 0;
        size_t n = std::min(count, buf_.size() - (size_t)off);
        memcpy(b, buf_.data() + off, n);
        return n;
    }
    int fstat(struct stat *st) override {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFREG | 0644;
        st->st_size = buf_.size();
        st->st_blksize = 4096;
        return 0;
    }
    int close() override { return 0; }
private:
    std::vector<uint8_t> buf_;
};

// Compact layer encoding for the LSMT harnesses. A real layer is 4 KiB header page + data + index +
// 4 KiB trailer page, mostly zeros; a fuzzer that caps input length (Mayhem's libFuzzer runs do) can
// not keep the trailer at the end of a 20 KiB file. The input is therefore
//   [0,512)    header prefix  (the rest of the 4 KiB header page is zero)
//   [512,1024) trailer prefix (the rest of the 4 KiB trailer page is zero)
//   [1024,..)  the index bytes
// and the data region between header and index is synthesised (a fixed pattern) up to the
// index_offset the trailer declares (clamped to 1 MiB). The result is a layer image.
inline std::vector<uint8_t> expand_layer(const uint8_t *d, size_t n) {
    const size_t kPage = 4096, kPrefix = 512;
    uint8_t h[kPrefix] = {0}, t[kPrefix] = {0};
    if (n > 0) memcpy(h, d, std::min(n, kPrefix));
    if (n > kPrefix) memcpy(t, d + kPrefix, std::min(n - kPrefix, kPrefix));
    const uint8_t *mid = n > 2 * kPrefix ? d + 2 * kPrefix : d;
    size_t mid_n = n > 2 * kPrefix ? n - 2 * kPrefix : 0;
    uint64_t index_offset;
    memcpy(&index_offset, t + 32, sizeof(index_offset));  // HeaderTrailer::index_offset
    size_t fill_end = (size_t)std::min<uint64_t>(index_offset, 1u << 20) & ~(size_t)511;
    if (fill_end < kPage) fill_end = kPage;
    size_t mid_pad = (mid_n + 511) & ~(size_t)511;
    std::vector<uint8_t> v(fill_end + mid_pad + kPage, 0);
    memcpy(v.data(), h, kPrefix);
    for (size_t i = kPage; i < fill_end; i++) v[i] = (uint8_t)((i * 7) ^ (i >> 5));
    if (mid_n) memcpy(v.data() + fill_end, mid, mid_n);
    memcpy(v.data() + v.size() - kPage, t, kPrefix);
    return v;
}

// Growable in-memory read/write file; writes past the cap fail with ENOSPC (same for every input).
class MemRW : public photon::fs::VirtualFile {
public:
    photon::fs::IFileSystem *filesystem() override { return nullptr; }
    ssize_t pread(void *b, size_t count, off_t off) override {
        if (off < 0) { errno = EINVAL; return -1; }
        if ((size_t)off >= buf_.size()) return 0;
        size_t n = std::min(count, buf_.size() - (size_t)off);
        memcpy(b, buf_.data() + off, n);
        return n;
    }
    ssize_t pwrite(const void *b, size_t count, off_t off) override {
        if (off < 0) { errno = EINVAL; return -1; }
        if ((size_t)off + count > kCap) { errno = ENOSPC; return -1; }
        if ((size_t)off + count > buf_.size()) buf_.resize(off + count);
        memcpy(buf_.data() + off, b, count);
        return count;
    }
    int fstat(struct stat *st) override {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFREG | 0644;
        st->st_size = buf_.size();
        st->st_blksize = 4096;
        return 0;
    }
    int ftruncate(off_t len) override {
        if (len < 0 || (size_t)len > kCap) { errno = ENOSPC; return -1; }
        buf_.resize(len);
        return 0;
    }
    int fallocate(int, off_t off, off_t len) override {
        if (off < 0 || len < 0 || (size_t)(off + len) > kCap) { errno = ENOSPC; return -1; }
        if ((size_t)(off + len) > buf_.size()) buf_.resize(off + len);
        return 0;
    }
    int close() override { return 0; }
    int fsync() override { return 0; }
    int fdatasync() override { return 0; }
    int fchmod(mode_t) override { return 0; }
    int fchown(uid_t, gid_t) override { return 0; }
private:
    static constexpr size_t kCap = 64u << 20;
    std::vector<uint8_t> buf_;
};

