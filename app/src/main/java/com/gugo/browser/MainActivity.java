package com.gugo.browser;

import android.app.*;
import android.content.*;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.webkit.*;
import android.widget.*;
import org.json.JSONTokener;
import org.json.JSONObject;
import java.util.Iterator;

public class MainActivity extends Activity {
    static { System.loadLibrary("gugo"); }
    private native String resolve(String input);
    private native String homeHtml();

    private static final String PC_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        + "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
    private WebView web;
    private EditText bar;
    private boolean desktop = true;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        LinearLayout top = new LinearLayout(this);
        bar = new EditText(this);
        bar.setSingleLine(true);
        bar.setHint("Tìm hoặc nhập địa chỉ");
        bar.setImeOptions(EditorInfo.IME_ACTION_GO);
        bar.setSelectAllOnFocus(true);
        Button menu = new Button(this);
        menu.setText("⋮");
        menu.setTextSize(22);
        top.addView(bar, new LinearLayout.LayoutParams(0, -2, 1));
        top.addView(menu, new LinearLayout.LayoutParams(140, -2));
        web = new WebView(this);
        root.addView(top);
        root.addView(web, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        applyMode();
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                return !r.getUrl().toString().startsWith("http");
            }
            @Override public void doUpdateVisitedHistory(WebView v, String url, boolean reload) {
                if (!bar.hasFocus()) bar.setText(url.startsWith("http") && !url.contains("home.local") ? url : "");
            }
        });

        bar.setOnEditorActionListener((v, id, e) -> {
            String url = resolve(bar.getText().toString());
            if (!url.isEmpty()) { bar.clearFocus(); web.requestFocus(); web.loadUrl(url); }
            return true;
        });
        menu.setOnClickListener(this::showMenu);
        goHome();
    }

    private void goHome() {
        web.loadDataWithBaseURL("https://home.local/", homeHtml(), "text/html", "utf-8", "https://home.local/");
    }

    private void applyMode() {
        WebSettings s = web.getSettings();
        s.setUserAgentString(desktop ? PC_UA : null);
        s.setUseWideViewPort(desktop);
        s.setLoadWithOverviewMode(desktop);
    }

    private void showMenu(View anchor) {
        PopupMenu m = new PopupMenu(this, anchor);
        String[] items = {"Trang chủ", "Tải lại", "Bản PC", "Dev: xem HTML"};
        for (int i = 0; i < items.length; i++) m.getMenu().add(0, i, i, items[i]);
        m.getMenu().findItem(2).setCheckable(true).setChecked(desktop);
        m.setOnMenuItemClickListener(it -> {
            switch (it.getItemId()) {
                case 0: goHome(); break;
                case 1: web.reload(); break;
                case 2: desktop = !desktop; applyMode(); web.reload(); break;
                case 3: viewSource(); break;
            }
            return true;
        });
        m.show();
    }

    private void viewSource() {
        // Lấy HTML của DOM hiện tại, cộng thêm nội dung mọi <script src> và
        // <link rel="stylesheet"> mà trang đang dùng, để xem "sâu" hơn thay vì
        // chỉ thấy khung DOM cơ bản.
        String js = "(async function(){"
            + "  function abs(u){ try { return new URL(u, location.href).href; } catch(e){ return u; } }"
            + "  var urls = Array.from(document.querySelectorAll('script[src]')).map(function(s){return abs(s.getAttribute('src'));})"
            + "    .concat(Array.from(document.querySelectorAll('link[rel=\"stylesheet\"]')).map(function(l){return abs(l.getAttribute('href'));}));"
            + "  var out = {'__html__': document.documentElement.outerHTML};"
            + "  for (var i=0;i<urls.length;i++){"
            + "    var u = urls[i];"
            + "    try { var r = await fetch(u); out[u] = await r.text(); }"
            + "    catch(e){ out[u] = '(Không tải được: ' + e + ')'; }"
            + "  }"
            + "  return JSON.stringify(out);"
            + "})()";

        web.evaluateJavascript(js, raw -> {
            String combined;
            try {
                String jsonStr = String.valueOf(new JSONTokener(raw).nextValue());
                JSONObject obj = new JSONObject(jsonStr);
                StringBuilder sb = new StringBuilder();
                Object html = obj.opt("__html__");
                sb.append("===== HTML (DOM đã render) =====\n");
                sb.append(html == null ? "" : html.toString().replace("><", ">\n<"));
                Iterator<String> keys = obj.keys();
                while (keys.hasNext()) {
                    String k = keys.next();
                    if (k.equals("__html__")) continue;
                    sb.append("\n\n===== ").append(k).append(" =====\n");
                    sb.append(obj.optString(k));
                }
                combined = sb.toString();
            } catch (Exception e) {
                combined = "Không đọc được dữ liệu trang";
            }
            final String full = combined;
            TextView t = new TextView(this);
            t.setTypeface(Typeface.MONOSPACE);
            t.setTextSize(11);
            t.setTextIsSelectable(true);
            t.setPadding(24, 24, 24, 24);
            t.setText(full.length() > 300000 ? full.substring(0, 300000) + "\n... (cắt bớt)" : full);
            ScrollView sv = new ScrollView(this);
            sv.addView(t);
            new AlertDialog.Builder(this).setTitle("Mã nguồn trang (HTML + JS/CSS liên kết)").setView(sv)
                .setPositiveButton("Đóng", null)
                .setNeutralButton("Copy", (d, w) -> {
                    String c = full.length() > 300000 ? full.substring(0, 300000) : full;
                    ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE))
                        .setPrimaryClip(ClipData.newPlainText("source", c));
                }).show();
        });
    }

    @Override public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }
}
