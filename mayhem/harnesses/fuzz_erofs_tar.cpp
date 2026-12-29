// Fuzzes LibErofs::extract_tar(): the EROFS "tar mode" builder (erofs-utils' tar parser and mkfs
// driven by overlaybd's callbacks) over an untrusted tar layer, the way overlaybd's apply path calls
// it: the output is a WarpFile (LSMT index + fs-meta file + remote target) and meta_only is true.
#include <photon/photon.h>
#include <photon/fs/filesystem.h>
#include <photon/fs/virtual-file.h>
#include <algorithm>
#include <vector>
#include "memfile.h"
#include "lsmt/file.h"
#include "tar/erofs/liberofs.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    MemFile src(data, size);
    MemRW findex, fsmeta, remote;
    LSMT::WarpFileArgs args(&findex, &fsmeta, &remote);
    args.virtual_size = 512ul << 20;
    auto *dev = LSMT::create_warpfile(args, false);
    if (!dev) return -1;
    int ret;
    {
        LibErofs erofs(dev, 4096, false);
        ret = erofs.extract_tar(&src, true, true);
    }
    delete dev;
    return ret ? -1 : 0;
}
