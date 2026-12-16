package com.metervpn.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.webkit.WebSettings;

import androidx.activity.result.ActivityResult;
import androidx.core.content.ContextCompat;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@CapacitorPlugin(name = "MeterVpn")
public class MeterVpnPlugin extends Plugin {
    private final ExecutorService pool = Executors.newFixedThreadPool(8);
    private Bus.Listener listener;
    private static volatile String pendingLink = null;
    private static final Map<String, String> LINKS = new HashMap<>();
    static {
        LINKS.put("channel", "https://t.me/MeterVPN");
        LINKS.put("bot", "https://t.me/meterVPN_bot");
    }

    @Override
    public void load() {
        listener = (state, message) -> {
            JSObject o = new JSObject();
            o.put("state", state);
            if (message != null) o.put("message", message);
            notifyListeners("state", o);
        };
        Bus.add(listener);
        Activity a = getActivity();
        if (a != null) takeLink(a.getIntent());
    }

    @Override
    protected void handleOnDestroy() {
        if (listener != null) Bus.remove(listener);
        pool.shutdownNow();
    }

    @Override
    protected void handleOnNewIntent(Intent intent) {
        String u = takeLink(intent);
        if (u != null) {
            pendingLink = null;
            JSObject o = new JSObject();
            o.put("url", u);
            notifyListeners("deepLink", o);
        }
    }

    private static String takeLink(Intent i) {
        if (i == null || i.getData() == null) return null;
        String s = i.getDataString();
        if (s == null) return null;
        String sc = i.getData().getScheme();
        if (!"metervpn".equalsIgnoreCase(sc) && !"happ".equalsIgnoreCase(sc)) return null;
        pendingLink = s;
        i.setData(null);
        return s;
    }

    @PluginMethod
    public void pendingLink(PluginCall call) {
        JSObject o = new JSObject();
        if (pendingLink != null) o.put("url", pendingLink);
        pendingLink = null;
        call.resolve(o);
    }

    @PluginMethod
    public void device(PluginCall call) {
        JSObject o = new JSObject();
        o.put("release", Build.VERSION.RELEASE);
        o.put("model", Build.MODEL);
        call.resolve(o);
    }

    @PluginMethod
    public void ports(PluginCall call) {
        final int preferred = call.getInt("preferred", 0);
        pool.execute(() -> {
            try {
                int http = (preferred >= 1024 && NetUtil.portFree(preferred)) ? preferred : NetUtil.freePort();
                int socks = NetUtil.freePort();
                while (socks == http) socks = NetUtil.freePort();
                JSObject o = new JSObject();
                o.put("http", http);
                o.put("socks", socks);
                call.resolve(o);
            } catch (Exception e) { call.reject("Не удалось выбрать свободные порты"); }
        });
    }

    @PluginMethod
    public void resolve(PluginCall call) {
        final JSArray hosts = call.getArray("hosts", new JSArray());
        pool.execute(() -> {
            JSObject pins = new JSObject();
            try {
                for (int i = 0; i < hosts.length(); i++) {
                    String h = hosts.getString(i);
                    String ip = NetUtil.resolve(h);
                    if (ip != null) pins.put(h, ip);
                }
            } catch (Exception ignored) { }
            JSObject o = new JSObject();
            o.put("pins", pins);
            call.resolve(o);
        });
    }

    @PluginMethod
    public void ping(PluginCall call) {
        final JSArray targets = call.getArray("targets", new JSArray());
        final int timeout = call.getInt("timeout", 3000);
        pool.execute(() -> {
            try {
                final int n = targets.length();
                final int[] res = new int[n];
                final java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(n);
                for (int i = 0; i < n; i++) {
                    final int idx = i;
                    final JSONObject t = targets.getJSONObject(i);
                    Thread th = new Thread(() -> {
                        res[idx] = NetUtil.tcpPing(t.optString("host"), t.optInt("port"), timeout);
                        latch.countDown();
                    });
                    th.setDaemon(true);
                    th.start();
                }
                latch.await(timeout + 1500L, java.util.concurrent.TimeUnit.MILLISECONDS);
                JSArray arr = new JSArray();
                for (int v : res) arr.put(v == 0 ? -1 : v);
                JSObject o = new JSObject();
                o.put("ms", arr);
                call.resolve(o);
            } catch (Exception e) { call.reject(String.valueOf(e.getMessage())); }
        });
    }

    @PluginMethod
    public void httpGet(PluginCall call) {
        final String url = call.getString("url");
        final int timeout = call.getInt("timeout", 15000);
        final boolean viaProxy = Boolean.TRUE.equals(call.getBoolean("viaProxy", false));
        final JSObject h = call.getObject("headers", new JSObject());
        pool.execute(() -> {
            try {
                Map<String, String> hs = new HashMap<>();
                Iterator<String> it = h.keys();
                while (it.hasNext()) { String k = it.next(); hs.put(k, h.optString(k)); }
                int proxy = viaProxy && Bus.ON.equals(Bus.state) ? Bus.httpPort : 0;
                NetUtil.Resp r = NetUtil.get(url, hs, timeout, proxy);
                JSObject o = new JSObject();
                o.put("status", r.status);
                o.put("body", r.body);
                JSObject hh = new JSObject();
                for (Map.Entry<String, String> e : r.headers.entrySet()) hh.put(e.getKey(), e.getValue());
                o.put("headers", hh);
                call.resolve(o);
            } catch (java.net.SocketTimeoutException e) {
                call.reject("timeout");
            } catch (Exception e) { call.reject(String.valueOf(e.getMessage())); }
        });
    }

    /** Запрос через локальный вход ядра, то есть через VPN (проверка IP и задержки). */
    @PluginMethod
    public void proxyGet(PluginCall call) {
        final String url = call.getString("url");
        final int timeout = call.getInt("timeout", 8000);
        pool.execute(() -> {
            if (!Bus.ON.equals(Bus.state) || Bus.httpPort <= 0) { call.reject("VPN не подключён"); return; }
            try {
                NetUtil.Resp r = NetUtil.get(url, null, timeout, Bus.httpPort);
                JSObject o = new JSObject();
                o.put("status", r.status);
                o.put("body", r.body);
                call.resolve(o);
            } catch (Exception e) { call.reject(String.valueOf(e.getMessage())); }
        });
    }

    @PluginMethod
    public void status(PluginCall call) {
        JSObject o = new JSObject();
        o.put("state", Bus.state);
        o.put("index", Bus.index);
        o.put("httpPort", Bus.httpPort);
        o.put("fp", Bus.fp);
        if (Bus.error != null) o.put("error", Bus.error);
        call.resolve(o);
    }

    @PluginMethod
    public void stats(PluginCall call) {
        JSObject o = new JSObject();
        o.put("running", Bus.ON.equals(Bus.state) || Bus.RECONNECTING.equals(Bus.state));
        o.put("up", Bus.up);
        o.put("down", Bus.down);
        call.resolve(o);
    }

    @PluginMethod
    public void start(PluginCall call) {
        final String session = call.getString("session");
        if (session == null) { call.reject("Нет параметров подключения"); return; }
        try {
            File f = new File(getContext().getFilesDir(), MeterVpnService.SESSION_FILE);
            try (FileOutputStream out = new FileOutputStream(f)) { out.write(session.getBytes(StandardCharsets.UTF_8)); }
            f.setReadable(false, false); f.setReadable(true, true); f.setWritable(false, false); f.setWritable(true, true);
        } catch (Exception e) { call.reject("Не удалось сохранить параметры подключения"); return; }
        Intent prep = VpnService.prepare(getContext());
        if (prep != null) startActivityForResult(call, prep, "vpnPermission");
        else launch(call);
    }

    @ActivityCallback
    private void vpnPermission(PluginCall call, ActivityResult result) {
        if (call == null) return;
        if (result.getResultCode() == Activity.RESULT_OK) launch(call);
        else call.reject("Нужно разрешение на создание VPN-подключения");
    }

    private void launch(final PluginCall call) {
        Bus.begin();
        try {
            Context c = getContext();
            ContextCompat.startForegroundService(c, new Intent(c, MeterVpnService.class).setAction(MeterVpnService.ACTION_START));
        } catch (Exception e) { Bus.fail("Не удалось запустить службу VPN: " + e.getMessage()); call.reject(Bus.error); return; }
        pool.execute(() -> {
            long end = System.currentTimeMillis() + 30000;
            while (System.currentTimeMillis() < end) {
                if (Bus.ON.equals(Bus.state)) {
                    JSObject o = new JSObject();
                    o.put("httpPort", Bus.httpPort);
                    call.resolve(o);
                    return;
                }
                if (Bus.OFF.equals(Bus.state) && Bus.error != null) { call.reject(Bus.error); return; }
                try { Thread.sleep(100); } catch (InterruptedException e) { return; }
            }
            call.reject("Подключение не удалось за 30 секунд");
        });
    }

    @PluginMethod
    public void stop(PluginCall call) {
        if (!Bus.OFF.equals(Bus.state)) {
            try {
                Context c = getContext();
                c.startService(new Intent(c, MeterVpnService.class).setAction(MeterVpnService.ACTION_STOP));
            } catch (Exception ignored) { Bus.set(Bus.OFF, null); }
        }
        pool.execute(() -> {
            long end = System.currentTimeMillis() + 6000;
            while (!Bus.OFF.equals(Bus.state) && System.currentTimeMillis() < end) {
                try { Thread.sleep(80); } catch (InterruptedException e) { break; }
            }
            call.resolve();
        });
    }

    @PluginMethod
    public void clipboard(PluginCall call) {
        final Activity a = getActivity();
        a.runOnUiThread(() -> {
            JSObject o = new JSObject();
            try {
                ClipboardManager cm = (ClipboardManager) a.getSystemService(Context.CLIPBOARD_SERVICE);
                ClipData d = cm == null ? null : cm.getPrimaryClip();
                if (d != null && d.getItemCount() > 0 && d.getItemAt(0).getText() != null) o.put("text", d.getItemAt(0).getText().toString());
            } catch (Exception ignored) { }
            call.resolve(o);
        });
    }

    @PluginMethod
    public void openLink(PluginCall call) {
        String url = LINKS.get(call.getString("key", ""));
        if (url != null) {
            try { getActivity().startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); } catch (Exception ignored) { }
        }
        call.resolve();
    }

    @PluginMethod
    public void setZoom(PluginCall call) {
        final double f = call.getDouble("factor", 1.0);
        getActivity().runOnUiThread(() -> {
            try {
                WebSettings ws = getBridge().getWebView().getSettings();
                ws.setTextZoom((int) Math.round(f * 100));
            } catch (Exception ignored) { }
        });
        call.resolve();
    }
}
