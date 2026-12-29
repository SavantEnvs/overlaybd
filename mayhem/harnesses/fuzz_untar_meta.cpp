// Fuzzes the tar stream parser (headers, PAX/GNU long names, sizes, checksums) through
// UnTar::dump_tar_headers(), the metadata-only mode overlaybd uses to index a layer: no target
// filesystem (extract_all() needs one), headers are written to a sink like the tar index file.
#include <photon/photon.h>
#include <photon/fs/filesystem.h>
#include "memfile.h"
#include <photon/fs/virtual-file.h>
#include <algorithm>
#include "tar/libtar.h"

// Collects the dumped header blocks, like the tar index file does.
class SinkFile : public photon::fs::VirtualFile {
public:
    photon::fs::IFileSystem *filesystem() override { return nullptr; }
    ssize_t pwrite(const void *, size_t count, off_t off) override {
        size_ = std::max<size_t>(size_, off + count);
        return count;
    }
    ssize_t pread(void *, size_t, off_t) override { errno = EINVAL; return -1; }
    int fstat(struct stat *st) override { memset(st, 0, sizeof(*st)); st->st_size = size_; return 0; }
    int close() override { return 0; }
    int fsync() override { return 0; }
    int fdatasync() override { return 0; }
    int fchmod(mode_t) override { return 0; }
    int fchown(uid_t, gid_t) override { return 0; }
    int ftruncate(off_t) override { return 0; }
private:
    size_t size_ = 0;
};

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    auto *mf = new MemFile(data, size);
    SinkFile sink;
    ssize_t n;
    {
        UnTar tar(mf, nullptr, 0, 4096, nullptr, true);
        n = tar.dump_tar_headers(&sink);
    }
    delete mf;
    return n < 0 ? -1 : 0;
}
