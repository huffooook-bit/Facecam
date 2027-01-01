#include <jni.h>
#include <android/log.h>
#include <EGL/egl.h>
#include <GLES3/gl3.h>

#include <zlib.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>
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
    uint32_t comp_size=0, uncomp_size=0, crc=0, lho=0;
    uint16_t method=0;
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
        std::streamoff sz = f.tellg();
        if(sz <= 22) return false;
        f.seekg(0);
        raw.resize((size_t)sz);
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
            ZipEntry e;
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
        for(const auto& kv : entries){
            const std::string& k = kv.first;
            if(k.size() > 3 && k.substr(k.size() - 3) == ".so") v.push_back(kv.second);
        }
        return v;
    }
};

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
layout(location=1) in vec3 aC;
uniform mat4 uMVP;
out vec3 vC;
void main(){ gl_Position = uMVP * vec4(aP,1.0); vC = aC; })";

static const char* FS_SRC = R"(#version 300 es
precision mediump float;
in vec3 vC;
out vec4 F;
void main(){ F = vec4(vC, 1.0); })";

static GLuint compile_sh(GLenum t, const char* s){
    GLuint sh = glCreateShader(t);
    glShaderSource(sh, 1, &s, nullptr);
    glCompileShader(sh);
    return sh;
}

static void rebuild_mesh(){
    g_mesh.v.clear();
    g_mesh.i.clear();
    if(!g_so_bytes.empty()){
        size_t n = std::min<size_t>(g_so_bytes.size(), 8192);
        int bars = 48;
        for(int b = 0; b < bars; ++b){
            float acc = 0; size_t cnt = 0;
            for(size_t i = b; i < n; i += bars){ acc += g_so_bytes[i]; ++cnt; }
            float v = cnt ? (acc / cnt) / 255.0f : 0.0f;
            float x0 = (float)b / bars * 2 - 1;
            float x1 = (float)(b + 1) / bars * 2 - 1;
            float h  = v * 2.0f;
            float z  = g_mode == 0 ? -0.5f : 0.0f;
            Vtx a{x0, 0, z, 0.9f, 0.2f, 0.4f + v};
            Vtx c{x0, h, z, 0.9f, 0.2f, 0.4f + v};
            Vtx d{x1, h, z, 0.4f, 0.3f, 1.0f - v};
            Vtx e{x1, 0, z, 0.4f, 0.3f, 1.0f - v};
            uint32_t base = (uint32_t)g_mesh.v.size();
            g_mesh.v.insert(g_mesh.v.end(), {a,c,d,e});
            g_mesh.i.insert(g_mesh.i.end(), {base,base+1,base+2, base,base+2,base+3});
        }
    }
    if(!g_mesh.vao) glGenVertexArrays(1, &g_mesh.vao);
    if(!g_mesh.vbo) glGenBuffers(1, &g_mesh.vbo);
    if(!g_mesh.ebo) glGenBuffers(1, &g_mesh.ebo);
    glBindVertexArray(g_mesh.vao);
    glBindBuffer(GL_ARRAY_BUFFER, g_mesh.vbo);
    glBufferData(GL_ARRAY_BUFFER, g_mesh.v.size() * sizeof(Vtx), g_mesh.v.data(), GL_DYNAMIC_DRAW);
    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, g_mesh.ebo);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, g_mesh.i.size() * sizeof(uint32_t), g_mesh.i.data(), GL_DYNAMIC_DRAW);
    glEnableVertexAttribArray(0);
    glVertexAttribPointer(0, 3, GL_FLOAT, GL_FALSE, sizeof(Vtx), (void*)0);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(1, 3, GL_FLOAT, GL_FALSE, sizeof(Vtx), (void*)(3 * sizeof(float)));
    glBindVertexArray(0);
}

extern "C" {

JNIEXPORT void JNICALL
Java_com_axiom_studio_MainActivity_nativeInit(JNIEnv*, jobject){ LOGI("nativeInit"); }

JNIEXPORT void JNICALL
Java_com_axiom_studio_MainActivity_nativeSetApk(JNIEnv* env, jobject, jstring jpath){
    const char* cpath = env->GetStringUTFChars(jpath, nullptr);
    std::string path(cpath);
    env->ReleaseStringUTFChars(jpath, cpath);

    if(!g_apk.load(path)){ LOGE("apk load failed"); return; }
    auto sos = g_apk.so_files();
    if(sos.empty()){ LOGE("no .so files"); return; }

    auto best = *std::max_element(sos.begin(), sos.end(),
        [](const ZipEntry& a, const ZipEntry& b){ return a.uncomp_size < b.uncomp_size; });

    g_so_name = best.name;
    g_apk.extract(best, g_so_bytes);
    g_so_bytes = unwrap_elf(g_so_bytes);
    g_elf.parse(g_so_bytes);
    rebuild_mesh();
}

JNIEXPORT jstring JNICALL
Java_com_axiom_studio_MainActivity_nativeDisasm(JNIEnv* env, jobject, jint offset, jint count){
    std::ostringstream os;
    if(g_so_bytes.empty()) return env->NewStringUTF("no apk loaded");

    os << "== ELF: " << g_so_name << " ==\n";
    os << "== Size: " << g_so_bytes.size() << " bytes ==\n";
    os << "== .text @ 0x" << std::hex << g_elf.text_off
       << " size 0x" << g_elf.text_size << std::dec << " ==\n\n";

    size_t base = (size_t)offset;
    if(g_elf.text_off && g_elf.text_size && base < g_elf.text_off) base = g_elf.text_off;
    if(base + (size_t)count * 4 > g_so_bytes.size()) count = (jint)((g_so_bytes.size() - base) / 4);

    for(int i = 0; i < count; ++i){
        size_t pos = base + (size_t)i * 4;
        if(pos + 4 > g_so_bytes.size()) break;
        uint32_t ins = *(uint32_t*)(g_so_bytes.data() + pos);
        char line[256];
        snprintf(line, sizeof(line), "%08zx:  %08x    %s\n", pos, ins, disasm_arm64(ins).c_str());
        os << line;
    }
    return env->NewStringUTF(os.str().c_str());
}

JNIEXPORT void JNICALL
Java_com_axiom_studio_MainActivity_nativeApplyPatch(JNIEnv*, jobject, jint offset, jint newByte){
    if(offset >= 0 && (size_t)offset < g_so_bytes.size()){
        g_so_bytes[offset] = (uint8_t)newByte;
        rebuild_mesh();
    }
}

JNIEXPORT jstring JNICALL
Java_com_axiom_studio_MainActivity_nativeGetSymbols(JNIEnv* env, jobject){
    std::ostringstream os;
    if(g_elf.symbols.empty()) return env->NewStringUTF("no symbols found");
    os << "== " << g_so_name << " symbols (" << g_elf.symbols.size() << ") ==\n\n";
    for(auto& s : g_elf.symbols){
        char buf[256];
        snprintf(buf, sizeof(buf), "0x%016llx  %s\n",
                 (unsigned long long)s.second, s.first.c_str());
        os << buf;
    }
    return env->NewStringUTF(os.str().c_str());
}

JNIEXPORT void JNICALL
Java_com_axiom_studio_MainActivity_nativeSetMode(JNIEnv*, jobject, jint mode){
    g_mode = (int)mode;
    rebuild_mesh();
}

JNIEXPORT void JNICALL
Java_com_axiom_studio_MainActivity_nativeRotate(JNIEnv*, jobject, jfloat dx, jfloat dy){
    g_rotX += dy * 0.01f;
    g_rotY += dx * 0.01f;
}

JNIEXPORT void JNICALL
Java_com_axiom_studio_MainActivity_nativeScale(JNIEnv*, jobject, jfloat s){
    g_scale = std::max(0.1f, std::min(10.0f, g_scale * s));
}

JNIEXPORT void JNICALL
Java_org_axiom_NativeGL_onSurfaceCreated(JNIEnv*, jclass){
    g_prog = glCreateProgram();
    glAttachShader(g_prog, compile_sh(GL_VERTEX_SHADER, VS_SRC));
    glAttachShader(g_prog, compile_sh(GL_FRAGMENT_SHADER, FS_SRC));
    glLinkProgram(g_prog);
    glEnable(GL_DEPTH_TEST);
    rebuild_mesh();
}

JNIEXPORT void JNICALL
Java_org_axiom_NativeGL_onSurfaceChanged(JNIEnv*, jclass, jint w, jint h){
    g_w = w; g_h = h;
    glViewport(0, 0, w, h);
}

JNIEXPORT void JNICALL
Java_org_axiom_NativeGL_onDrawFrame(JNIEnv*, jclass){
    glClearColor(0.05f, 0.05f, 0.08f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    if(!g_prog) return;
    glUseProgram(g_prog);

    float cx = cos(g_rotX), sx = sin(g_rotX);
    float cy = cos(g_rotY), sy = sin(g_rotY);
    float aspect = (float)g_w / (float)g_h;

    float mvp[16] = {
        cy * g_scale / aspect, 0,            sy * g_scale, 0,
        sx * sy,               cx * g_scale, -sx * cy,     0,
        -sy,                   0,             cy,           0,
        0,                     0,             0,            1
    };

    glUniformMatrix4fv(glGetUniformLocation(g_prog, "uMVP"), 1, GL_FALSE, mvp);

    if(g_mesh.vao && !g_mesh.i.empty()){
        glBindVertexArray(g_mesh.vao);
        glDrawElements(GL_TRIANGLES, (GLsizei)g_mesh.i.size(), GL_UNSIGNED_INT, 0);
        glBindVertexArray(0);
    }
}

}
