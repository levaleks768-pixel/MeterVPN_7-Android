package com.metervpn.app;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class NetUtil {
    private NetUtil() { }

    static int freePort() throws java.io.IOException {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) { return s.getLocalPort(); }
    }

    static boolean portFree(int port) {
        try (ServerSocket s = new ServerSocket(port, 1, InetAddress.getByName("127.0.0.1"))) { return true; } catch (Exception e) { return false; }
    }

    static boolean portOpen(int port) {
        try (Socket s = new Socket()) { s.connect(new InetSocketAddress("127.0.0.1", port), 150); return true; } catch (Exception e) { return false; }
    }

    /** Задержка TCP-соединения в мс или -1. */
    static int tcpPing(String host, int port, int timeout) {
        long t0 = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), timeout);
            return (int) Math.max(1, (System.nanoTime() - t0) / 1_000_000);
        } catch (Exception e) { return -1; }
    }

    /** IPv4-адрес предпочтительнее, иначе IPv6; null, если имя не разрешилось. */
    static String resolve(String host) {
        try {
            InetAddress[] all = InetAddress.getAllByName(host);
            for (InetAddress a : all) if (a instanceof java.net.Inet4Address) return a.getHostAddress();
            return all.length > 0 ? all[0].getHostAddress() : null;
        } catch (Exception e) { return null; }
    }

    static final class Resp {
        int status; String body = ""; java.util.Map<String, String> headers = new java.util.HashMap<>();
    }

    /** GET; proxyPort > 0 — через локальный HTTP-вход ядра (то есть через VPN). */
    static Resp get(String url, Map<String, String> headers, int timeoutMs, int proxyPort) throws Exception {
        URL u = new URL(url);
        HttpURLConnection c = proxyPort > 0
                ? (HttpURLConnection) u.openConnection(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxyPort)))
                : (HttpURLConnection) u.openConnection();
        try {
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs);
            c.setInstanceFollowRedirects(true);
            c.setRequestMethod("GET");
            if (headers != null) for (Map.Entry<String, String> e : headers.entrySet()) c.setRequestProperty(e.getKey(), e.getValue());
            Resp r = new Resp();
            r.status = c.getResponseCode();
            for (Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
                if (e.getKey() != null && !e.getValue().isEmpty()) r.headers.put(e.getKey().toLowerCase(java.util.Locale.ROOT), e.getValue().get(0));
            }
            InputStream in = r.status >= 400 ? c.getErrorStream() : c.getInputStream();
            if (in != null) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192]; int n; long total = 0;
                while ((n = in.read(buf)) > 0) { total += n; if (total > 6_000_000) throw new java.io.IOException("Слишком большой ответ"); out.write(buf, 0, n); }
                r.body = out.toString("UTF-8");
                in.close();
            }
            return r;
        } finally { c.disconnect(); }
    }

    static List<String> list(org.json.JSONArray a) {
        List<String> l = new ArrayList<>();
        if (a != null) for (int i = 0; i < a.length(); i++) l.add(a.optString(i));
        return l;
    }
}
