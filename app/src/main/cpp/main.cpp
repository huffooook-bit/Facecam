#include <jni.h>
#include <string>
#include <cctype>
#include <cstdio>

static std::string encode(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c=='-' || c=='_' || c=='.' || c=='~') out += c;
        else { char b[4]; std::snprintf(b, sizeof b, "%%%02X", c); out += b; }
    }
    return out;
}

// Gõ link thì vào link, gõ chữ thì tìm Google
static std::string resolve(std::string in) {
    size_t a = in.find_first_not_of(" \t\n");
    if (a == std::string::npos) return "";
    in = in.substr(a, in.find_last_not_of(" \t\n") - a + 1);
    if (in.rfind("http://", 0) == 0 || in.rfind("https://", 0) == 0) return in;
    if (in.find(' ') == std::string::npos && in.find('.') != std::string::npos)
        return "https://" + in;
    return "https://www.google.com/search?q=" + encode(in);
}

static const char* HOME = R"HTML(<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Gugồ</title>
<style>body{font-family:Arial,sans-serif;text-align:center;margin-top:18vh;background:#fff}
h1{font-size:64px;color:#3367d6;margin:0 0 24px}
input{width:80%;max-width:560px;padding:14px 20px;font-size:18px;border:1px solid #ccc;border-radius:30px}
button{margin-top:20px;padding:10px 20px;font-size:15px;border:0;border-radius:6px;background:#f2f2f2}</style></head>
<body><h1>Gugồ</h1><form action="https://www.google.com/search">
<input name="q" placeholder="Tìm kiếm..." autocomplete="off"><br>
<button>Tìm kiếm</button></form></body></html>)HTML";

extern "C" JNIEXPORT jstring JNICALL
Java_com_gugo_browser_MainActivity_resolve(JNIEnv* env, jobject, jstring input) {
    const char* p = env->GetStringUTFChars(input, nullptr);
    std::string url = resolve(p);
    env->ReleaseStringUTFChars(input, p);
    return env->NewStringUTF(url.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_gugo_browser_MainActivity_homeHtml(JNIEnv* env, jobject) {
    return env->NewStringUTF(HOME);
}
