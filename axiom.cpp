#include <jni.h>
#include <android/log.h>
#include <EGL/egl.h>
#include <GLES3/gl3.h>

#include <zlib.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cmath>
#include <string>
#include <vector>
#include <unordered_map>
#include <fstream>
#include <algorithm>
#include <sstream>

#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "AXIOM", __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  "AXIOM", __VA_ARGS__)

struct ZipEntry {
    std::string name;
    uint32_t comp_size{}, uncomp_size{}, crc{}, lho{};
    uint16_t method{};
};

struct Apk {
    std::vector<uint8_t> raw;
    std::unordered_map<std::string, ZipEntry> entries;

    static uint16_t r16(const uint8_t* p){ uint16_t v; memcpy(&v,p,2); return v; }
    static uint32_t r32(const uint8_t* p){ uint32_t v; memcpy(&v,p,4); return v; }

    bool load(const std::string& path){
        std::ifstream f(path, std::ios::binary);
        if(!f) return false;
        f.seekg(0, std::ios::end);
        size_t sz = f.tellg();
        if(sz == (size_t)-1 || sz < 22) return false;
        f.seekg(0);
        raw.resize(sz);
        f.read((char*)raw.data(), sz);
        return parse_cd();
    }

    bool parse_cd(){
        const uint8_t EOCD[4] = {0x50,0x4b,0x05,0x06};
        const uint8_t CD[4]   = {0x50,0x4b,0x01,0x02};
        size_t eocd = std::string::npos;
        for(size_t i = raw.size() - 22; i > 0; --i)
            if(!memcmp(raw.data() + i, EOCD, 4)){ eocd = i; break; }
        if(eocd == std::string::npos) return false;

        uint16_t total = r16(raw.data() + eocd + 10);
        uint32_t off   = r32(raw.data() + eocd + 16);
        size_t p = off;
        for(uint16_t i = 0; i < total && p + 46 < raw.size(); ++i){
            if(memcmp(raw.data() + p, CD, 4)) break;
            ZipEntry e{};
            e.method      = r16(raw.data() + p + 10);
            e.crc         = r32(raw.data() + p + 16);
            e.comp_size   = r32(raw.data() + p + 20);
            e.uncomp_size = r32(raw.data() + p + 24);
            uint16_t nl   = r16(raw.data() + p + 28);
            uint16_t el   = r16(raw.data() + p + 30);
            uint16_t cl   = r16(raw.data() + p + 32);
            e.lho         = r32(raw.data() + p + 42);
            e.name.assign((const char*)raw.data() + p + 46, nl);
            entries[e.name] = e;
            p += 46 + nl + el + cl;
        }
        return !entries.empty();
    }

    bool extract(const ZipEntry& e, std::vector<uint8_t>& out) const {
        size_t p = e.lho;
        if(p + 30 > raw.size()) return false;
        uint16_t nl = r16(raw.data() + p + 26);
        uint16_t el = r16(raw.data() + p + 28);
        size_t doff = p + 30 + nl + el;
        if(doff + e.comp_size > raw.size()) return false;

        if(e.method == 0){
            out.assign(raw.begin() + doff, raw.begin() + doff + e.comp_size);
            return true;
        }
        if(e.method == 8){
            out.resize(e.uncomp_size);
            z_stream s{};
            s.next_in   = (uint8_t*)raw.data() + doff;
            s.avail_in  = e.comp_size;
            s.next_out  = out.data();
            s.avail_out = e.uncomp_size;
            if(inflateInit2(&s, -MAX_WBITS) != Z_OK) return false;
            int rc = inflate(&s, Z_FINISH);
            inflateEnd(&s);
            return rc == Z_STREAM_END;
        }
        return false;
    }

    std::vector<ZipEntry> so_files() const {
        std::vector<ZipEntry> v;
        for(auto& [k, e] : entries)
            if(k.size() > 3 && k.substr(k.size() - 3) == ".so") v.push_back(e);
        return v;
    }
};

// ─── Dò ELF ẩn / bóc header giả / XOR 1-byte ───
static std::vector<uint8_t> try_xor_brute(const std::vector<uint8_t>& data, size_t start){
    for(int key = 1; key < 256; ++key){
        if(start + 4 > data.size()) break;
        if((data[start]^key)==0x7F && (data[start+1]^key)=='E' &&
           (data[start+2]^key)=='L' && (data[start+3]^key)=='F'){
            std::vector<uint8_t> out(data.size() - start);
            for(size_t i = start; i < data.size(); ++i) out[i-start] = data[i] ^ (uint8_t)key;
            return out;
        }
    }
    return {};
}

static std::vector<uint8_t> unwrap_elf(const std::vector<uint8_t>& data){
    if(data.size() >= 4 && data[0]==0x7F && data[1]=='E' && data[2]=='L' && data[3]=='F')
        return data;
    for(size_t i = 4; i + 4 < data.size(); ++i)
        if(data[i]==0x7F && data[i+1]=='E' && data[i+2]=='L' && data[i+3]=='F')
            return std::vector<uint8_t>(data.begin() + i, data.end());
    auto x = try_xor_brute(data, 0);
    if(!x.empty()) return x;
    for(size_t skip = 1; skip <= 0x2000 && skip + 4 < data.size(); ++skip)
        if(data[skip]==0x7F && data[skip+1]=='E' && data[skip+2]=='L' && data[skip+3]=='F')
            return std::vector<uint8_t>(data.begin() + skip, data.end());
    return data;
}

static const char* cond_name(uint32_t c){
    static const char* n[16] = {"eq","ne","cs","cc","mi","pl","vs","vc",
                                "hi","ls","ge","lt","gt","le","al","nv"};
    return n[c & 15];
}

static std::string disasm_arm64(uint32_t ins){
    char buf[128];
    if((ins & 0x7C000000) == 0x14000000){
        int32_t imm = ((int32_t)(ins << 6)) >> 6;
        bool link = (ins >> 31) & 1;
        snprintf(buf, sizeof(buf), "%s #%+d (0x%x)", link ? "bl" : "b", imm * 4, imm * 4);
        return buf;
    }
    if((ins & 0xFFFFFC1F) == 0xD65F0000) return "ret";
    if((ins & 0xFFFFFC1F) == 0xD61F0000) return "br x" + std::to_string((ins >> 5) & 31);
    if((ins & 0xFFFFFC1F) == 0xD63F0000) return "blr x" + std::to_string((ins >> 5) & 31);
    if((ins & 0x7F800000) == 0x52800000){
        int rd = ins & 31; uint32_t imm = (ins >> 5) & 0xFFFF; int hw = (ins >> 21) & 3;
        snprintf(buf, sizeof(buf), "movz x%d, #0x%x, lsl #%d", rd, imm, hw * 16);
        return buf;
    }
    if((ins & 0x7F800000) == 0xF2800000){
        int rd = ins & 31; uint32_t imm = (ins >> 5) & 0xFFFF; int hw = (ins >> 21) & 3;
        snprintf(buf, sizeof(buf), "movk x%d, #0x%x, lsl #%d", rd, imm, hw * 16);
        return buf;
    }
    if((ins & 0x1F000000) == 0x11000000){
        bool is_sub = (ins >> 30) & 1;
        int rd = ins & 31, rn = (ins >> 5) & 31;
        uint32_t imm = (ins >> 10) & 0xFFF;
        snprintf(buf, sizeof(buf), "%s x%d, x%d, #0x%x", is_sub ? "sub" : "add", rd, rn, imm);
        return buf;
    }
    if((ins & 0x3B000000) == 0x39000000){
        bool load = (ins >> 22) & 1;
        int rt = ins & 31, rn = (ins >> 5) & 31;
        uint32_t imm = ((ins >> 10) & 0xFFF) * 8;
        snprintf(buf, sizeof(buf), "%s x%d, [x%d, #0x%x]", load ? "ldr" : "str", rt, rn, imm);
        return buf;
    }
    if(ins == 0xD503201F) return "nop";
    snprintf(buf, sizeof(buf), ".word 0x%08x ; cond=%s", ins, cond_name(ins));
    return buf;
}

struct ElfInfo {
    bool is64 = false;
    std::vector<std::pair<std::string, uint64_t>> symbols;
    uint64_t text_off = 0, text_size = 0;

    bool parse(const std::vector<uint8_t>& d){
        symbols.clear();
        text_off = text_size = 0;
        if(d.size() < 64 || !(d[0] == 0x7F && d[1] == 'E' && d[2] == 'L' && d[3] == 'F')) return false;
        is64 = d[4] == 2;
        if(!is64) return false;

        uint64_t shoff = *(const uint64_t*)&d[40];
        uint16_t shentsize = *(const uint16_t*)&d[58];
        uint16_t shnum     = *(const uint16_t*)&d[60];
        uint16_t shstrndx  = *(const uint16_t*)&d[62];
        if(shoff + (uint64_t)shnum * shentsize > d.size()) return false;

        uint64_t str_off = 0;
        if(shstrndx < shnum){
            const uint8_t* sh = d.data() + shoff + (uint64_t)shstrndx * shentsize;
            str_off = *(const uint64_t*)(sh + 24);
        }

        for(uint16_t i = 0; i < shnum; ++i){
            const uint8_t* sh = d.data() + shoff + (uint64_t)i * shentsize;
            uint32_t name_i = *(const uint32_t*)(sh + 0);
            uint32_t type   = *(const uint32_t*)(sh + 4);
            uint64_t off    = *(const uint64_t*)(sh + 24);
            uint64_t sz     = *(const uint64_t*)(sh + 32);
            const char* sname = (str_off + name_i < d.size()) ?
                                (const char*)(d.data() + str_off + name_i) : "";

            if(strcmp(sname, ".text") == 0){ text_off = off; text_size = sz; }

            if(type == 2){
                uint32_t entsize = *(const uint32_t*)(sh + 56);
                if(entsize == 0) entsize = 24;
                size_t count = sz / entsize;
                uint64_t link_off = 0;
                uint32_t link = *(const uint32_t*)(sh + 40);
                if(link < shnum){
                    const uint8_t* lsh = d.data() + shoff + (uint64_t)link * shentsize;
                    link_off = *(const uint64_t*)(lsh + 24);
                }
                for(size_t j = 1; j < count; ++j){
                    const uint8_t* sym = d.data() + off + j * entsize;
                    uint32_t n_i = *(const uint32_t*)(sym + 0);
                    uint64_t val = *(const uint64_t*)(sym + 8);
                    if(link_off + n_i < d.size()){
                        std::string nm((const char*)(d.data() + link_off + n_i));
                        if(!nm.empty()) symbols.push_back({nm, val});
                    }
                }
            }
        }
        return true;
    }
};

static Apk g_apk;
static ElfInfo g_elf;
static std::vector<uint8_t> g_so_bytes;
static std::string g_so_name;

struct Vtx { float x,y,z, r,g,b; };
struct Mesh { std::vector<Vtx> v; std::vector<uint32_t> i; GLuint vao=0,vbo=0,ebo=0; };
static Mesh g_mesh;
static int g_mode = 0;
static float g_rotX = 0, g_rotY = 0, g_scale = 1.0f;
static int g_w = 1280, g_h = 720;
static GLuint g_prog = 0;

static const char* VS_SRC = R"(#version 300 es
layout(location=0) in vec3 aP;
layout(location=1) in vec3 a
