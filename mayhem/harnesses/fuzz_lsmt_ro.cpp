// Fuzzes LSMT::open_file_ro(): header/trailer/index validation, then the read path.
#include <photon/photon.h>
#include <photon/fs/filesystem.h>
#include <algorithm>
#include <vector>
#include "memfile.h"
#include "lsmt/file.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    auto *mf = new MemFile(expand_layer(data, size));
    auto *f = LSMT::open_file_ro(mf, false);  // no ownership: freed here either way
    if (!f) { delete mf; return -1; }
    struct stat st;
    f->fstat(&st);
    char buf[16384];
    off_t last = st.st_size > (off_t)sizeof(buf) ? st.st_size - sizeof(buf) : 0;
    for (off_t off : {(off_t)0, (off_t)4096, (off_t)(1 << 20), last})
        f->pread(buf, sizeof(buf), off);
    std::vector<LSMT::Segment> segs;
    f->seek_data(0, std::min<off_t>(st.st_size, 1 << 26), segs);  // virtual size can be huge
    // more of the read-only API on the opened layer: uuid and layer list
    UUID uu;
    f->get_uuid(uu);
    f->get_lower_files();
    delete f;
    delete mf;
    return 0;
}
