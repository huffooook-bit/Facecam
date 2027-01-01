// axiom.cpp — single-file APK .so decryptor + 2D/3D editable viewer
// Built via GitHub Actions workflow with glad2 (GL 3.3 core), GLFW, ImGui, OpenSSL, zlib.

#define GLFW_INCLUDE_NONE
#include <glad/gl.h>
#include <GLFW/glfw3.h>
#include <imgui.h>
#include <imgui_impl_glfw.h>
#include <imgui_impl_opengl3.h>

#include <openssl/evp.h>
#include <zlib.h>

#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <fstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <memory>

// ───────────────────────── APK PARSER ─────────────────────────
struct ZipEntry {
    std::string  name;
    uint32_t     comp_size, uncomp_size, crc, lho;
    uint16_t     method;
};

struct ApkParser {
    std::vector<uint8_t> data;
    std::unordered_map<std::string, ZipEntry> entries;

    static uint16_t r16(const uint8_t* p){ uint16_t v; memcpy(&v,p,2); return v; }
    static uint32_t r32(const uint8_t* p){ uint32_t v; memcpy(&v,p,4); return v; }

    bool load(const std::string& path){
        std::ifstream f(path, std::ios::binary);
        if(!f) return false;
        f.seekg(0,std::ios::end); data.resize(f.tellg()); f.seekg(0);
        f.read((char*)data.data(), data.size());
        return parse_cd();
    }

    bool parse_cd(){
        const uint8_t EOCD[4]={0x50,0x4b,0x05,0x06}, CD[4]={0x50,0x4b,0x01,0x02};
        if(data.size()<22) return false;
        size_t eocd=std::string::npos;
        for(size_t i=data.size()-22;i>0;--i)
            if(!memcmp(data.data()+i,EOCD,4)){eocd=i;break;}
        if(eocd==std::string::npos) return false;
        uint16_t total=r16(data.data()+eocd+10);
        uint32_t off=r32(data.data()+eocd+16);
        size_t p=off;
        for(uint16_t i=0;i<total && p+46<data.size();++i){
            if(memcmp(data.data()+p,CD,4)) break;
            ZipEntry e{};
            e.method=r16(data.data()+p+10);
            e.crc=r32(data.data()+p+16);
            e.comp_size=r32(data.data()+p+20);
            e.uncomp_size=r32(data.data()+p+24);
            uint16_t nl=r16(data.data()+p+28), el=r16(data.data()+p+30), cl=r16(data.data()+p+32);
            e.lho=r32(data.data()+p+42);
            e.name.assign((const char*)data.data()+p+46, nl);
            entries[e.name]=e;
            p+=46+nl+el+cl;
        }
        return true;
    }

    bool extract(const ZipEntry& e, std::vector<uint8_t>& out) const {
        size_t p=e.lho;
        if(p+30>data.size()) return false;
        uint16_t nl=r16(data.data()+p+26), el=r16(data.data()+p+28);
        size_t doff=p+30+nl+el;
        if(doff+e.comp_size>data.size()) return false;
        if(e.method==0){
            out.assign(data.begin()+doff, data.begin()+doff+e.comp_size);
            return true;
        }
        if(e.method==8){
            out.resize(e.uncomp_size);
            z_stream s{}; s.next_in=(uint8_t*)data.data()+doff; s.avail_in=e.comp_size;
            s.next_out=out.data(); s.avail_out=e.uncomp_size;
            if(inflateInit2(&s,-MAX_WBITS)!=Z_OK) return false;
            int rc=inflate(&s,Z_FINISH); inflateEnd(&s);
            return rc==Z_STREAM_END;
        }
        return false;
    }

    std::vector<ZipEntry> so_files() const {
        std::vector<ZipEntry> v;
        for(auto& [k,e]:entries)
            if(k.size()>3 && k.substr(k.size()-3)==".so") v.push_back(e);
        return v;
    }
};

// ───────────────────────── CRYPTO ─────────────────────────
enum class Mode { AES_ECB, AES_CBC, AES_CTR, XOR, RC4 };

static std::vector<uint8_t> aes_dec(const std::vector<uint8_t>& d,
    const std::vector<uint8_t>& k, const std::vector<uint8_t>& iv, Mode m)
{
    const EVP_CIPHER* c = m==Mode::AES_ECB?EVP_aes_256_ecb():
                          m==Mode::AES_CBC?EVP_aes_256_cbc():EVP_aes_256_ctr();
    std::vector<uint8_t> o(d.size()+16);
    EVP_CIPHER_CTX* x=EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(x,c,nullptr,k.data(),
        (m==Mode::AES_ECB)?nullptr:iv.data());
    EVP_CIPHER_CTX_set_padding(x,0);
    int l=0,t=0;
    EVP_DecryptUpdate(x,o.data(),&l,d.data(),(int)d.size()); t=l;
    EVP_DecryptFinal_ex(x,o.data()+t,&l); t+=l;
    EVP_CIPHER_CTX_free(x); o.resize(t); return o;
}

static std::vector<uint8_t> xor_dec(const std::vector<uint8_t>& d,
    const std::vector<uint8_t>& k)
{
    std::vector<uint8_t> o(d.size());
    for(size_t i=0;i<d.size();++i) o[i]=d[i]^k[i%k.size()];
    return o;
}

static std::vector<uint8_t> rc4_dec(const std::vector<uint8_t>& d,
    const std::vector<uint8_t>& k)
{
    uint8_t S[256]; for(int i=0;i<256;++i) S[i]=(uint8_t)i;
    uint8_t j=0;
    for(int i=0;i<256;++i){ j=(uint8_t)(j+S[i]+k[i%k.size()]); std::swap(S[i],S[j]); }
    std::vector<uint8_t> o(d.size()); uint8_t i=0; j=0;
    for(size_t n=0;n<d.size();++n){
        i=(uint8_t)(i+1); j=(uint8_t)(j+S[i]); std::swap(S[i],S[j]);
        o[n]=d[n]^S[(uint8_t)(S[i]+S[j])];
    }
    return o;
}

static bool is_elf(const std::vector<uint8_t>& d){
    return d.size()>=4 && d[0]==0x7F && d[1]=='E' && d[2]=='L' && d[3]=='F';
}

// ───────────────────────── 2D/3D SCENE ─────────────────────────
struct Vertex { float x,y,z; float r,g,b; };

struct Mesh {
    std::vector<Vertex> verts;
    std::vector<uint32_t> idx;
    GLuint vao=0, vbo=0, ebo=0;

    void upload(){
        if(!vao) glGenVertexArrays(1,&vao);
        if(!vbo) glGenBuffers(1,&vbo);
        if(!ebo) glGenBuffers(1,&ebo);
        glBindVertexArray(vao);
        glBindBuffer(GL_ARRAY_BUFFER,vbo);
        glBufferData(GL_ARRAY_BUFFER,verts.size()*sizeof(Vertex),verts.data(),GL_DYNAMIC_DRAW);
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER,ebo);
        glBufferData(GL_ELEMENT_ARRAY_BUFFER,idx.size()*sizeof(uint32_t),idx.data(),GL_DYNAMIC_DRAW);
        glEnableVertexAttribArray(0);
        glVertexAttribPointer(0,3,GL_FLOAT,GL_FALSE,sizeof(Vertex),(void*)0);
        glEnableVertexAttribArray(1);
        glVertexAttribPointer(1,3,GL_FLOAT,GL_FALSE,sizeof(Vertex),(void*)(3*sizeof(float)));
        glBindVertexArray(0);
    }

    void draw(){
        if(!vao||idx.empty()) return;
        glBindVertexArray(vao);
        glDrawElements(GL_TRIANGLES, (GLsizei)idx.size(), GL_UNSIGNED_INT, 0);
        glBindVertexArray(0);
    }
};

struct Scene {
    Mesh mesh;
    float rotX=0, rotY=0, scale=1.0f;
    float panX=0, panY=0;

    void build_from_so(const std::vector<uint8_t>& so){
        mesh.verts.clear(); mesh.idx.clear();
        size_t n = std::min<size_t>(so.size(), 4096);
        if(n==0) n=64;
        int bars = 32;

        // 2D layer (z=0)
        for(int b=0;b<bars;++b){
            float v = 0;
            size_t cnt = 0;
            for(size_t i=b; i<n; i+=bars){ v += so[i]; ++cnt; }
            v = cnt ? (v / cnt) / 255.0f : 0.0f;
            float x0=(float)b/bars*2-1, x1=(float)(b+1)/bars*2-1;
            float h=v*2;
            Vertex a{x0,0,0, 0.2f+v,0.4f,1.0f-v};
            Vertex c{x0,h,0, 0.2f+v,0.4f,1.0f-v};
            Vertex d{x1,h,0, 1.0f-v,0.4f,0.2f+v};
            Vertex e{x1,0,0, 1.0f-v,0.4f,0.2f+v};
            uint32_t base = (uint32_t)mesh.verts.size();
            mesh.verts.insert(mesh.verts.end(),{a,c,d,e});
            mesh.idx.insert(mesh.idx.end(),{base,base+1,base+2, base,base+2,base+3});
        }

        // 3D depth layer (z=-0.5)
        for(int b=0;b<bars;++b){
            float v = 0;
            size_t cnt = 0;
            for(size_t i=b; i<n; i+=bars){ v += so[i]; ++cnt; }
            v = cnt ? (v / cnt) / 255.0f : 0.0f;
            float x0=(float)b/bars*2-1, x1=(float)(b+1)/bars*2-1;
            float z=-0.5f;
            float h=v*2;
            Vertex a{x0,0,z, 0.8f,0.2f,0.6f};
            Vertex c{x0,h,z, 0.8f,0.2f,0.6f};
            Vertex d{x1,h,z, 0.6f,0.2f,0.8f};
            Vertex e{x1,0,z, 0.6f,0.2f,0.8f};
            uint32_t bb = (uint32_t)mesh.verts.size();
            mesh.verts.insert(mesh.verts.end(),{a,c,d,e});
            mesh.idx.insert(mesh.idx.end(),{bb,bb+1,bb+2, bb,bb+2,bb+3});
        }

        mesh.upload();
    }
};

// ───────────────────────── MAIN ─────────────────────────
int main(int argc, char** argv){
    if(argc<2){
        printf("usage: axiom_viewer <file.apk> [--key HEX] [--iv HEX]\n");
        return 1;
    }

    std::string path = argv[1];
    std::vector<uint8_t> key, iv;
    for(int i=2;i<argc;++i){
        if(!strcmp(argv[i],"--key") && i+1<argc){
            std::string h=argv[++i];
            for(size_t j=0;j+1<h.size();j+=2)
                key.push_back((uint8_t)strtol(h.substr(j,2).c_str(),nullptr,16));
        } else if(!strcmp(argv[i],"--iv") && i+1<argc){
            std::string h=argv[++i];
            for(size_t j=0;j+1<h.size();j+=2)
                iv.push_back((uint8_t)strtol(h.substr(j,2).c_str(),nullptr,16));
        }
    }

    ApkParser apk;
    if(!apk.load(path)){ fprintf(stderr,"apk load failed\n"); return 1; }
    auto sos = apk.so_files();
    printf("[axiom] %zu .so files found\n", sos.size());
    if(sos.empty()) return 1;

    std::vector<uint8_t> raw;
    apk.extract(sos[0], raw);
    std::vector<uint8_t> plain = raw;
    if(!is_elf(raw) && key.size()==32){
        plain = iv.empty()? aes_dec(raw,key,{},Mode::AES_ECB)
                          : aes_dec(raw,key,iv,Mode::AES_CBC);
    }
    printf("[axiom] %s — ELF:%s size:%zu\n", sos[0].name.c_str(),
           is_elf(plain)?"yes":"no", plain.size());

    if(!glfwInit()){ fprintf(stderr,"glfw fail\n"); return 1; }
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR,3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR,3);
    glfwWindowHint(GLFW_OPENGL_PROFILE,GLFW_OPENGL_CORE_PROFILE);
    GLFWwindow* win = glfwCreateWindow(1280,800,"Axiom APK Viewer",nullptr,nullptr);
    if(!win){ glfwTerminate(); return 1; }
    glfwMakeContextCurrent(win);

    if(!gladLoadGL((GLADloadfunc)glfwGetProcAddress)){
        fprintf(stderr,"glad fail\n");
        glfwTerminate();
        return 1;
    }
    glfwSwapInterval(1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::StyleColorsDark();
    ImGui_ImplGlfw_InitForOpenGL(win,true);
    ImGui_ImplOpenGL3_Init("#version 330");

    Scene scene;
    scene.build_from_so(plain);

    const char* VS = R"(#version 330 core
        layout(location=0) in vec3 aP;
        layout(location=1) in vec3 aC;
        uniform mat4 uMVP;
        out vec3 vC;
        void main(){ gl_Position=uMVP*vec4(aP,1); vC=aC; })";

    const char* FS = R"(#version 330 core
        in vec3 vC; out vec4 F;
        void main(){ F=vec4(vC,1); })";

    auto compile=[](GLenum t,const char* s){
        GLuint sh=glCreateShader(t); glShaderSource(sh,1,&s,nullptr);
        glCompileShader(sh); return sh;
    };

    GLuint prog=glCreateProgram();
    glAttachShader(prog,compile(GL_VERTEX_SHADER,VS));
    glAttachShader(prog,compile(GL_FRAGMENT_SHADER,FS));
    glLinkProgram(prog);

    glEnable(GL_DEPTH_TEST);

    while(!glfwWindowShouldClose(win)){
        glfwPollEvents();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        int w,h; glfwGetFramebufferSize(win,&w,&h);
        glViewport(0,0,w,h);
        glClearColor(0.05f,0.05f,0.08f,1);
        glClear(GL_COLOR_BUFFER_BIT|GL_DEPTH_BUFFER_BIT);

        glUseProgram(prog);
        float c=cos(scene.rotX), s=sin(scene.rotX);
        float cy=cos(scene.rotY), sy=sin(scene.rotY);
        float mvp[16] = {
            cy*scene.scale, 0, sy*scene.scale, 0,
            s*sy, c*scene.scale, -s*cy, 0,
            -sy, 0, cy, 0,
            scene.panX, scene.panY, 0, 1
        };
        glUniformMatrix4fv(glGetUniformLocation(prog,"uMVP"),1,GL_FALSE,mvp);
        scene.mesh.draw();

        ImGui::Begin("Axiom Controls");
        ImGui::Text("File: %s", sos[0].name.c_str());
        ImGui::Text("Size: %zu bytes | ELF: %s",
                    plain.size(), is_elf(plain)?"YES":"NO");
        ImGui::SliderFloat("Rotate X",&scene.rotX,-3.14f,3.14f);
        ImGui::SliderFloat("Rotate Y",&scene.rotY,-3.14f,3.14f);
        ImGui::SliderFloat("Scale",&scene.scale,0.1f,5.0f);
        ImGui::SliderFloat("Pan X",&scene.panX,-2,2);
        ImGui::SliderFloat("Pan Y",&scene.panY,-2,2);
        if(ImGui::Button("Rebuild Mesh")) scene.build_from_so(plain);
        ImGui::End();

        ImGui::Render();
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(win);
    }

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwTerminate();
    return 0;
}
