// Known-answer functional test for the overlaybd format libraries (run by mayhem/test.sh),
// and, with `gen <dir>`, the generator of the committed fuzz seeds.
//   LSMT layer write -> commit -> open_file_ro / open_files_ro -> read back
//   ZFile compress (lz4, zstd) -> is_zfile -> zfile_open_ro(verify) -> read back
//   gzip index create -> new_gzfile -> read back
//   tar -> UnTar::extract_all into a local directory -> check the files
// Prints "PASS <name>" / "FAIL <name>" per check; exit status is non-zero iff a check failed.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <string>
#include <vector>
#include <photon/photon.h>
#include <photon/fs/localfs.h>
#include <photon/fs/filesystem.h>
#include "lsmt/file.h"
#include "zfile/zfile.h"
#include "gzindex/gzfile.h"
#include "tar/libtar.h"
#include "config.h"

using photon::fs::IFile;

static int failures = 0;
static std::string work, seeds;

static void check(bool ok, const char *name) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) failures++;
}

static IFile *open_rw(const std::string &p) {
    return photon::fs::open_localfile_adaptor(p.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
}

static std::vector<char> slurp(const std::string &p) {
    std::vector<char> v;
    FILE *f = fopen(p.c_str(), "rb");
    if (!f) return v;
    char b[65536];
    size_t n;
    while ((n = fread(b, 1, sizeof(b), f)) > 0) v.insert(v.end(), b, b + n);
    fclose(f);
    return v;
}

static void spit(const std::string &p, const std::vector<char> &v) {
    FILE *f = fopen(p.c_str(), "wb");
    if (!f) return;
    fwrite(v.data(), 1, v.size(), f);
    fclose(f);
}

static void save_seed(const char *dir, const char *name, const std::vector<char> &v) {
    if (seeds.empty()) return;
    std::string d = seeds + "/" + dir;
    mkdir(d.c_str(), 0755);
    spit(d + "/" + name, v);
}

static std::vector<char> pattern(size_t n, unsigned seed) {
    std::vector<char> v(n);
    for (size_t i = 0; i < n; i++) v[i] = (char)((i * 7 + seed) ^ (i >> 5));
    return v;
}

// compact layer seed for fuzz_lsmt_ro / fuzz_warpfile (see expand_layer in memfile.h):
// 512 B header prefix, 512 B trailer prefix, then the index bytes. The data region is synthesised.
static std::vector<char> compact_layer(const std::vector<char> &v) {
    std::vector<char> out;
    if (v.size() < 8192) return out;
    uint64_t index_offset;
    memcpy(&index_offset, v.data() + v.size() - 4096 + 32, sizeof(index_offset));
    out.insert(out.end(), v.begin(), v.begin() + 512);
    out.insert(out.end(), v.end() - 4096, v.end() - 4096 + 512);
    // keep the used index entries: the rest of the index is sentinels (offset 0x3ffffffffffff)
    const unsigned char sent[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x03, 0x00};
    uint64_t used = 0, total = (v.size() - 4096 - index_offset) / 16;
    while (used < total && memcmp(v.data() + index_offset + used * 16, sent, 8) != 0) used++;
    out.insert(out.end(), v.begin() + index_offset, v.begin() + index_offset + used * 16);
    memcpy(out.data() + 512 + 40, &used, sizeof(used));  // trailer's index_size
    return out;
}

// ---- LSMT ----
static std::string make_layer(const char *name, uint64_t off1, unsigned seed1, uint64_t off2,
                              unsigned seed2, const UUID &parent) {
    std::string data = work + "/" + name + ".data", idx = work + "/" + name + ".idx",
                out = work + "/" + name + ".lsmt";
    LSMT::LayerInfo li(open_rw(data), open_rw(idx));
    li.virtual_size = 1 << 22;
    li.parent_uuid = parent;
    auto *rw = LSMT::create_file_rw(li, true);
    auto a = pattern(8192, seed1), b = pattern(4096, seed2);
    rw->pwrite(a.data(), a.size(), off1);
    rw->pwrite(b.data(), b.size(), off2);
    LSMT::CommitArgs ca(open_rw(out));
    ca.uuid = li.uuid;
    int r = rw->commit(ca);
    delete ca.as;
    delete rw;
    return r == 0 ? out : "";
}

static void test_lsmt() {
    UUID none;
    none.clear();
    std::string l0 = make_layer("l0", 0, 1, 65536, 2, none);
    check(!l0.empty(), "lsmt: commit layer 0");
    auto *f0 = photon::fs::open_localfile_adaptor(l0.c_str(), O_RDONLY);
    auto *ro = LSMT::open_file_ro(f0, true);
    check(ro != nullptr, "lsmt: open_file_ro");
    if (!ro) return;
    char buf[8192];
    auto a = pattern(8192, 1), b = pattern(4096, 2);
    check(ro->pread(buf, 8192, 0) == 8192 && memcmp(buf, a.data(), 8192) == 0,
          "lsmt: read written extent 0");
    check(ro->pread(buf, 4096, 65536) == 4096 && memcmp(buf, b.data(), 4096) == 0,
          "lsmt: read written extent 1");
    memset(buf, 0xff, sizeof(buf));
    check(ro->pread(buf, 4096, 32768) == 4096 && buf[0] == 0 && buf[4095] == 0 &&
              memcmp(buf, std::vector<char>(4096, 0).data(), 4096) == 0,
          "lsmt: hole reads as zeros");
    struct stat st;
    ro->fstat(&st);
    check(st.st_size == (1 << 22), "lsmt: virtual size");
    delete ro;

    // stack: layer 1 overwrites part of layer 0
    UUID u0;
    UUID::String s;
    std::string l1 = make_layer("l1", 4096, 9, 131072, 10, none);
    check(!l1.empty(), "lsmt: commit layer 1");
    IFile *files[2] = {photon::fs::open_localfile_adaptor(l0.c_str(), O_RDONLY),
                       photon::fs::open_localfile_adaptor(l1.c_str(), O_RDONLY)};
    auto *st2 = LSMT::open_files_ro(files, 2, true);
    check(st2 != nullptr, "lsmt: open_files_ro (2 layers)");
    if (st2) {
        auto n1 = pattern(8192, 9);
        check(st2->pread(buf, 4096, 0) == 4096 && memcmp(buf, a.data(), 4096) == 0,
              "lsmt: stack lower layer visible");
        check(st2->pread(buf, 4096, 4096) == 4096 && memcmp(buf, n1.data(), 4096) == 0,
              "lsmt: stack upper layer shadows lower");
        delete st2;
    }
    std::vector<char> v;
    v = slurp(l0);
    save_seed("fuzz_lsmt_ro", "layer0.lsmt", compact_layer(v));
    save_seed("fuzz_lsmt_ro", "layer1.lsmt", compact_layer(slurp(l1)));
    save_seed("fuzz_warpfile", "layer0.lsmt", compact_layer(v));
    save_seed("fuzz_warpfile", "layer1.lsmt", compact_layer(slurp(l1)));
    auto l1v = slurp(l1);
    std::vector<char> st_seed = {0, (char)(v.size() & 0xff), (char)(v.size() >> 8)};
    if (v.size() < 65536) {
        st_seed.insert(st_seed.end(), v.begin(), v.end());
        st_seed.insert(st_seed.end(), l1v.begin(), l1v.end());
        save_seed("fuzz_lsmt_stack", "two_layers.bin", st_seed);
    }
}

// ---- ZFile ----
static void test_zfile() {
    auto src = pattern(300000, 3);
    for (size_t i = 0; i < src.size(); i += 3) src[i] = 'a' + (i / 4096) % 5;  // compressible
    std::string sp = work + "/z.src";
    spit(sp, src);
    struct { uint8_t algo; const char *name; } algos[] = {{ZFile::CompressOptions::LZ4, "lz4"},
                                                          {ZFile::CompressOptions::ZSTD, "zstd"}};
    for (auto &al : algos) {
        std::string zp = work + "/z." + al.name;
        auto *in = photon::fs::open_localfile_adaptor(sp.c_str(), O_RDONLY);
        auto *out = open_rw(zp);
        ZFile::CompressOptions opt(al.algo, 4096, 1);
        ZFile::CompressArgs args(opt);
        std::string nm = std::string("zfile ") + al.name;
        check(ZFile::zfile_compress(in, out, &args) == 0, (nm + ": compress").c_str());
        delete in;
        delete out;
        auto *zf = photon::fs::open_localfile_adaptor(zp.c_str(), O_RDONLY);
        check(ZFile::is_zfile(zf) == 1, (nm + ": is_zfile").c_str());
        auto *z = ZFile::zfile_open_ro(zf, true, true);
        check(z != nullptr, (nm + ": open_ro (verify)").c_str());
        if (z) {
            struct stat st;
            z->fstat(&st);
            check(st.st_size == (off_t)src.size(), (nm + ": uncompressed size").c_str());
            std::vector<char> back(src.size());
            size_t got = 0;
            while (got < back.size()) {
                ssize_t n = z->pread(back.data() + got, std::min<size_t>(65536, back.size() - got), got);
                if (n <= 0) break;
                got += n;
            }
            check(got == src.size() && back == src, (nm + ": content round trip").c_str());
            delete z;
        }
        save_seed("fuzz_zfile", (std::string(al.name) + ".zfile").c_str(), slurp(zp));
    }
    auto *plain = photon::fs::open_localfile_adaptor(sp.c_str(), O_RDONLY);
    check(ZFile::is_zfile(plain) == 0, "zfile: plain file is not a zfile");
    delete plain;
}

// ---- gzip index ----
static void test_gz() {
    auto src = pattern(2 << 20, 5);
    for (size_t i = 0; i < src.size(); i += 2) src[i] = 'x';
    uLongf cap = compressBound(src.size()) + 64;
    std::vector<char> gz(cap);
    z_stream zs = {};
    deflateInit2(&zs, 6, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY);
    zs.next_in = (Bytef *)src.data();
    zs.avail_in = src.size();
    zs.next_out = (Bytef *)gz.data();
    zs.avail_out = cap;
    deflate(&zs, Z_FINISH);
    gz.resize(zs.total_out);
    deflateEnd(&zs);
    std::string gp = work + "/g.gz", ip = work + "/g.idx";
    spit(gp, gz);
    auto *gzf = photon::fs::open_localfile_adaptor(gp.c_str(), O_RDONLY);
    check(is_gzfile(gzf), "gzindex: is_gzfile");
    check(create_gz_index(gzf, ip.c_str(), 1048576) == 0, "gzindex: create_gz_index");
    auto *idx = photon::fs::open_localfile_adaptor(ip.c_str(), O_RDONLY);
    auto *g = new_gzfile(gzf, idx, false);
    check(g != nullptr, "gzindex: new_gzfile");
    if (g) {
        std::vector<char> back(100000);
        check(g->pread(back.data(), back.size(), 1500000) == (ssize_t)back.size() &&
                  memcmp(back.data(), src.data() + 1500000, back.size()) == 0,
              "gzindex: random access read");
        check(g->pread(back.data(), 10, 0) == 10 && memcmp(back.data(), src.data(), 10) == 0,
              "gzindex: read at start");
        delete g;
    }
    auto iv = slurp(ip);
    if (!seeds.empty() && gz.size() < (1u << 20)) {
        std::vector<char> s = {(char)(gz.size() & 0xff), (char)(gz.size() >> 8 & 0xff),
                               (char)(gz.size() >> 16 & 0xff), (char)(gz.size() >> 24)};
        s.insert(s.end(), gz.begin(), gz.end());
        s.insert(s.end(), iv.begin(), iv.end());
        save_seed("fuzz_gzfile", "small.gzidx", s);
    }
}

// ---- tar ----
static void tar_hdr(std::vector<char> &out, const std::string &name, char type, size_t size,
                    const std::string &link = "") {
    char h[512] = {0};
    snprintf(h, 100, "%s", name.c_str());
    snprintf(h + 100, 8, "%07o", type == '5' ? 0755 : 0644);
    snprintf(h + 108, 8, "%07o", 0);
    snprintf(h + 116, 8, "%07o", 0);
    snprintf(h + 124, 12, "%011zo", size);
    snprintf(h + 136, 12, "%011o", 1700000000);
    h[156] = type;
    snprintf(h + 157, 100, "%s", link.c_str());
    memcpy(h + 257, "ustar", 6);
    memcpy(h + 263, "00", 2);
    memset(h + 148, ' ', 8);
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += (unsigned char)h[i];
    snprintf(h + 148, 8, "%06o", sum);
    h[155] = ' ';
    out.insert(out.end(), h, h + 512);
}
static void tar_file(std::vector<char> &out, const std::string &name, const std::string &body) {
    tar_hdr(out, name, '0', body.size());
    out.insert(out.end(), body.begin(), body.end());
    out.resize((out.size() + 511) / 512 * 512);
}

static void test_tar() {
    std::vector<char> t;
    tar_hdr(t, "dir/", '5', 0);
    tar_file(t, "dir/hello.txt", "hello overlaybd\n");
    tar_file(t, "dir/big.bin", std::string(5000, 'B'));
    tar_hdr(t, "dir/link", '2', 0, "hello.txt");
    tar_file(t, "dir/.wh.gone", "");
    t.resize(t.size() + 1024);
    std::string tp = work + "/t.tar", root = work + "/root";
    mkdir(root.c_str(), 0755);
    spit(tp, t);
    save_seed("fuzz_untar_meta", "basic.tar", t);
    {   // GNU long name + PAX path records, parsed by the same header reader
        std::vector<char> l;
        std::string longname = "long/" + std::string(150, 'n') + "/file.txt";
        tar_hdr(l, "././@LongLink", 'L', longname.size() + 1);
        l.insert(l.end(), longname.begin(), longname.end());
        l.push_back(0);
        l.resize((l.size() + 511) / 512 * 512);
        tar_file(l, "short", "gnu long name body\n");
        std::string rec = "28 path=pax/dir/paxname.txt\n";
        tar_hdr(l, "PaxHeaders/x", 'x', rec.size());
        l.insert(l.end(), rec.begin(), rec.end());
        l.resize((l.size() + 511) / 512 * 512);
        tar_file(l, "ignored", "pax body\n");
        l.resize(l.size() + 1024);
        save_seed("fuzz_untar_meta", "longname.tar", l);
    }
    auto *tf = photon::fs::open_localfile_adaptor(tp.c_str(), O_RDONLY);
    auto *fs = photon::fs::new_localfs_adaptor(root.c_str());
    // pre-existing file that the whiteout must remove
    spit(root + "/dir_gone_placeholder", {});
    {
        UnTar tar(tf, fs, TAR_CHECK_EUID, 4096);
        check(tar.extract_all() == 0, "tar: extract_all");
    }
    auto h = slurp(root + "/dir/hello.txt");
    check(std::string(h.begin(), h.end()) == "hello overlaybd\n", "tar: regular file content");
    auto big = slurp(root + "/dir/big.bin");
    check(big.size() == 5000 && big[0] == 'B' && big[4999] == 'B', "tar: file spanning blocks");
    char lb[64] = {0};
    check(readlink((root + "/dir/link").c_str(), lb, sizeof(lb) - 1) > 0 &&
              std::string(lb) == "hello.txt",
          "tar: symlink target");
    struct stat st;
    check(stat((root + "/dir").c_str(), &st) == 0 && S_ISDIR(st.st_mode), "tar: directory");
    delete fs;
    delete tf;
}

// ---- JSON config ----
static void test_config() {
    const char *js = "{\"repoBlobUrl\":\"https://reg.example/v2/img/blobs\",\"lowers\":["
                     "{\"digest\":\"sha256:abc\",\"size\":4096,\"dir\":\"/l0\"},"
                     "{\"file\":\"/x/y\",\"size\":7}],"
                     "\"upper\":{\"index\":\"/u/idx\",\"data\":\"/u/data\"},\"block4k\":false}";
    ImageConfigNS::ImageConfig cfg;
    check(cfg.ParseJSONStream(js) && cfg.is_valid(), "config: parse + is_valid");
    check(cfg.repoBlobUrl() == "https://reg.example/v2/img/blobs", "config: repoBlobUrl");
    auto lowers = cfg.lowers();
    check(lowers.size() == 2 && lowers[0].size() == 4096 && lowers[0].digest() == "sha256:abc" &&
              lowers[1].file() == "/x/y",
          "config: lowers");
    check(cfg.upper().data() == "/u/data" && !cfg.block4k(), "config: upper and defaults");
    ImageConfigNS::ImageConfig bad;
    check(bad.ParseJSONStream("{\"lowers\": 5}") && !bad.is_valid(), "config: invalid lowers rejected");
    if (!seeds.empty()) save_seed("fuzz_image_config", "image.json", std::vector<char>(js, js + strlen(js)));
}

int main(int argc, char **argv) {
    if (argc >= 3 && !strcmp(argv[1], "gen")) seeds = argv[2];
    photon::init(photon::INIT_EVENT_NONE, photon::INIT_IO_NONE);
    const char *tmp = getenv("TMPDIR");
    std::string tpl = std::string(tmp ? tmp : "/tmp") + "/obdselftestXXXXXX";
    std::vector<char> tb(tpl.begin(), tpl.end());
    tb.push_back(0);
    if (!mkdtemp(tb.data())) return 2;
    work = tb.data();
    test_lsmt();
    test_zfile();
    test_gz();
    test_tar();
    test_config();
    std::string cmd = "rm -rf '" + work + "'";
    if (system(cmd.c_str())) {}
    printf("DONE failures=%d\n", failures);
    return failures ? 1 : 0;
}
