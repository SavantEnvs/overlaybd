// Fuzzes ZFile::zfile_open_ro(): header, jump table and index-size validation, then
// lz4/zstd decompression and crc32 verification on read.
#include <photon/photon.h>
#include <photon/fs/filesystem.h>
#include "memfile.h"
#include "zfile/zfile.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    auto *mf = new MemFile(data, size);
    if (ZFile::is_zfile(mf) != 1) { delete mf; return -1; }
    auto *f = ZFile::zfile_open_ro(mf, true, false);
    if (!f) { delete mf; return -1; }
    struct stat st;
    f->fstat(&st);
    static char buf[ZFile::MAX_READ_SIZE];
    off_t total = 0;
    for (off_t off = 0; off < st.st_size && total < (1 << 22); off += sizeof(buf)) {
        ssize_t n = f->pread(buf, sizeof(buf), off);
        if (n <= 0) break;
        total += n;
    }
    delete f;
    delete mf;
    return 0;
}
