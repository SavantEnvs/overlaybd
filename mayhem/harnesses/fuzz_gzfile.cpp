// Fuzzes the gzip random-access index (gzindex): input = [u32 LE gz length][gzip data][index].
#include <photon/photon.h>
#include <photon/fs/filesystem.h>
#include "memfile.h"
#include "gzindex/gzfile.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return -1;
    uint32_t gzlen = data[0] | data[1] << 8 | data[2] << 16 | (uint32_t)data[3] << 24;
    if (gzlen > size - 4) return -1;
    auto *gz = new MemFile(data + 4, gzlen);
    auto *idx = new MemFile(data + 4 + gzlen, size - 4 - gzlen);
    auto *f = new_gzfile(gz, idx, false);
    if (f) {
        struct stat st;
        f->fstat(&st);
        static char buf[65536];
        off_t total = 0;
        for (off_t off = 0; off < st.st_size && total < (1 << 22); off += sizeof(buf)) {
            ssize_t n = f->pread(buf, sizeof(buf), off);
            if (n <= 0) break;
            total += n;
        }
        delete f;
    }
    delete gz;
    delete idx;
    return f ? 0 : -1;
}
