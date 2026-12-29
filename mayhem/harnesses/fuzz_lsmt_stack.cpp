// Fuzzes stacking several LSMT layers (open_files_ro): input = [n][n-1 x u16 LE lengths][layers].
// The last layer takes the remaining bytes; files[0] is the lowest layer.
#include <photon/photon.h>
#include <photon/fs/filesystem.h>
#include <vector>
#include "memfile.h"
#include "lsmt/file.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    size_t n = data[0] % 3 + 2;  // 2..4 layers
    size_t hdr = 1 + (n - 1) * 2;
    if (size < hdr) return -1;
    std::vector<MemFile *> mfs;
    size_t pos = hdr;
    for (size_t i = 0; i < n; i++) {
        size_t len = size - pos;
        if (i + 1 < n) {
            size_t want = data[1 + i * 2] | data[2 + i * 2] << 8;
            if (want < len) len = want;
        }
        mfs.push_back(new MemFile(data + pos, len));
        pos += len;
    }
    std::vector<photon::fs::IFile *> files(mfs.begin(), mfs.end());
    auto *f = LSMT::open_files_ro(files.data(), files.size(), false);
    if (f) {
        struct stat st;
        f->fstat(&st);
        char buf[16384];
        off_t last = st.st_size > (off_t)sizeof(buf) ? st.st_size - sizeof(buf) : 0;
        for (off_t off : {(off_t)0, (off_t)4096, (off_t)(1 << 20), last})
            f->pread(buf, sizeof(buf), off);
        delete f;
    }
    for (auto *m : mfs) delete m;
    return f ? 0 : -1;
}
