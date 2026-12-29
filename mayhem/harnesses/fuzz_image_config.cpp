// Fuzzes overlaybd's JSON configuration: the per-device image config (repo URL, lower layers,
// upper layer) and the global service config, each parsed, validated and then read like the
// service does (is_valid() first, accessors after).
#include <string>
#include <vector>
#include "config.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::string json((const char *)data, size);  // Parse() wants a NUL-terminated string
    bool parsed = false;
    {
        ImageConfigNS::ImageConfig cfg;
        if (cfg.ParseJSONStream(json)) {
            parsed = true;
            if (cfg.is_valid()) {
                cfg.repoBlobUrl();
                cfg.resultFile();
                cfg.accelerationLayer();
                cfg.block4k();
                for (auto &l : cfg.lowers()) {
                    l.file(); l.digest(); l.size(); l.dir(); l.gzipIndex(); l.targetFile();
                }
                auto up = cfg.upper();
                up.index(); up.data(); up.target();
                cfg.download().enable();
            }
        }
    }
    {
        ImageConfigNS::GlobalConfig g;
        if (g.ParseJSONStream(json)) {
            parsed = true;
            g.ioEngine(); g.logLevel(); g.logPath(); g.workpoolSize();
            g.download().enable();
            g.cacheConfig().cacheDir();
            g.credentialConfig().path();
            g.exporterConfig().port();
        }
    }
    return parsed ? 0 : -1;
}
