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
        web.evaluateJavascript("document.documentElement.outerHTML", json -> {
            String html;
            try { html = String.valueOf(new JSONTokener(json).nextValue()); }
            catch (Exception e) { html = "Không đọc được HTML"; }
            final String full = html.replace("><", ">\n<");
            TextView t = new TextView(this);
            t.setTypeface(Typeface.MONOSPACE);
            t.setTextSize(11);
            t.setTextIsSelectable(true);
            t.setPadding(24, 24, 24, 24);
            t.setText(full.length() > 200000 ? full.substring(0, 200000) + "\n... (cắt bớt)" : full);
            ScrollView sv = new ScrollView(this);
            sv.addView(t);
            new AlertDialog.Builder(this).setTitle("HTML của trang").setView(sv)
                .setPositiveButton("Đóng", null)
                .setNeutralButton("Copy", (d, w) -> {
                    String c = full.length() > 200000 ? full.substring(0, 200000) : full;
                    ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE))
                        .setPrimaryClip(ClipData.newPlainText("html", c));
                }).show();
        });
    }

    @Override public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }
}
