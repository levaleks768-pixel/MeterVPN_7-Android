
package com.metervpn.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.RejectedExecutionException;

import hev.htproxy.TProxyService;

/**
 * VPN-служба: Xray + tun2socks.
 * Управление ресурсами выполняется последовательно через exec.
 */
public class MeterVpnService extends VpnService {
    static final String ACTION_START = "com.metervpn.app.START";
    static final String ACTION_STOP = "com.metervpn.app.STOP";
    static final String SESSION_FILE = "session.json";

    private static final String CHANNEL = "metervpn_status";
    private static final int NOTIF_ID = 1;
    private static final int MTU = 1500;

    private final ExecutorService exec =
            Executors.newSingleThreadExecutor();

    private final Handler main =
            new Handler(Looper.getMainLooper());

    private volatile boolean wanted = false;
    private volatile int gen = 0;
    private volatile boolean destroying = false;

    // Все ресурсы ниже управляются из exec.
    private Session session;
    private XrayProcess xray;
    private ParcelFileDescriptor tun;
    private ScheduledExecutorService ticker;
    private ConnectivityManager.NetworkCallback netCb;
    private Network lastNet;
    private boolean needRestart;
    private long lastUp, lastDown;
    private String lastText = "";

    static final class Session {
        String config, dns = "cloudflare", name = "", fp = "";
        int socks, http, index;
        boolean killSwitch;

        static Session read(File f) {
            try (java.io.FileInputStream in =
                         new java.io.FileInputStream(f)) {

                byte[] b = new byte[(int) f.length()];
                int off = 0;

                while (off < b.length) {
                    int n = in.read(b, off, b.length - off);
                    if (n < 0) break;
                    off += n;
                }

                JSONObject j = new JSONObject(
                        new String(b, 0, off, StandardCharsets.UTF_8));

                Session s = new Session();
                s.config = j.getString("config");
                s.socks = j.getInt("socks");
                s.http = j.getInt("http");
                s.killSwitch = j.optBoolean("killSwitch");
                s.dns = j.optString("dns", "cloudflare");
                s.index = j.optInt("index", -1);
                s.name = j.optString("name", "");
                s.fp = j.optString("fp", "");

                return s;
            } catch (Exception e) {
                return null;
            }
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();

        if (ACTION_STOP.equals(action)) {
            wanted = false;
            gen++;

            submit(() -> {
                teardown();
                Bus.set(Bus.OFF, null);

                main.post(() -> {
                    stopForeground(true);
                    stopSelfResult(startId);
                });
            });

            return START_NOT_STICKY;
        }

        if (destroying) {
            return START_NOT_STICKY;
        }

        notifyForeground(text("Подключение…", null));

        final Session s = Session.read(
                new File(getFilesDir(), SESSION_FILE));

        if (s == null) {
            Bus.fail("Нет сохранённых параметров подключения");
            stopForeground(true);
            stopSelf(startId);
            return START_NOT_STICKY;
        }

        wanted = true;
        final int myGen = ++gen;

        if (!Bus.CONNECTING.equals(Bus.state)) {
            Bus.begin();
        }

        submit(() -> doStart(s, myGen));
        return START_STICKY;
    }

    private void doStart(Session s, int myGen) {
        try {
            teardown();

            if (!wanted || myGen != gen) return;

            session = s;

            Bus.index = s.index;
            Bus.httpPort = s.http;
            Bus.fp = s.fp;
            Bus.up = 0;
            Bus.down = 0;

            startXray();

            if (!wanted || myGen != gen) {
                teardown();
                return;
            }

            establishTun();
            startTproxy();
            registerNetwork();
            startTicker();

            Bus.error = null;
            Bus.set(Bus.ON, null);
            update("Подключено", s.name);

        } catch (Throwable e) {
            if (myGen != gen) return;

            String msg = e instanceof UnsatisfiedLinkError
                    ? "Не найдена библиотека tun2socks"
                    : String.valueOf(e.getMessage());

            wanted = false;
            teardown();
            Bus.fail(msg);

            main.post(() -> {
                stopForeground(true);
                stopSelf();
            });
        }
    }

    private void startXray() throws IOException {
        File f = new File(getFilesDir(), "run.json");

        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(session.config.getBytes(StandardCharsets.UTF_8));
        }

        f.setReadable(false, false);
        f.setReadable(true, true);
        f.setWritable(false, false);
        f.setWritable(true, true);

        final XrayProcess x =
                XrayProcess.start(this, f, session.socks);

        xray = x;
        final int myGen = gen;

        Thread w = new Thread(() -> {
            try {
                x.process.waitFor();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }

            submit(() -> {
                if (xray == x && wanted && myGen == gen) {
                    reconnect(myGen);
                }
            });
        }, "xray-watch");

        w.setDaemon(true);
        w.start();
    }

    private void reconnect(int myGen) {
        if (!wanted || myGen != gen) return;

        Bus.set(Bus.RECONNECTING, null);
        update("Восстановление соединения…", session.name);

        String last = "";

        for (int attempt = 1; attempt <= 5; attempt++) {
            if (!sleepWhileWanted(
                    attempt == 1 ? 300 :
                            Math.min(1500 * attempt, 6000),
                    myGen)) {
                return;
            }

            try {
                if (xray != null) {
                    xray.kill();
                    xray = null;
                }

                startXray();

                if (!wanted || myGen != gen) return;

                Bus.set(Bus.ON, null);
                update("Подключено", session.name);
                return;

            } catch (IOException e) {
                last = String.valueOf(e.getMessage());
            }
        }

        if (!wanted || myGen != gen) return;

        if (session.killSwitch) {
            Bus.set(Bus.BLOCKED, last);
            update("Интернет заблокирован: нет соединения",
                    session.name);
        } else {
            wanted = false;
            teardown();
            Bus.fail(last);

            main.post(() -> {
                stopForeground(true);
                stopSelf();
            });
        }
    }

    private boolean sleepWhileWanted(long ms, int myGen) {
        long end = System.currentTimeMillis() + ms;

        while (System.currentTimeMillis() < end) {
            if (!wanted || myGen != gen) return false;

            try {
                Thread.sleep(80);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        return wanted && myGen == gen;
    }

    private void establishTun() throws IOException {
        String d4, d6;

        switch (session.dns) {
            case "google":
                d4 = "8.8.8.8";
                d6 = "2001:4860:4860::8888";
                break;

            case "quad9":
                d4 = "9.9.9.9";
                d6 = "2620:fe::fe";
                break;

            default:
                d4 = "1.1.1.1";
                d6 = "2606:4700:4700::1111";
        }

        Builder b = new Builder();
        b.setSession("MeterVPN");
        b.setMtu(MTU);
        b.addAddress("198.18.0.1", 30);
        b.addAddress("fd00:6d74:7270::1", 126);
        b.addRoute("0.0.0.0", 0);
        b.addRoute("::", 0);
        b.addDnsServer(d4);
        b.addDnsServer(d6);
        b.setMetered(false);

        try {
            b.addDisallowedApplication(getPackageName());
        } catch (Exception e) {
            throw new IOException(
                    "Не удалось исключить приложение из туннеля");
        }

        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP |
                        Intent.FLAG_ACTIVITY_NEW_TASK);

        b.setConfigureIntent(PendingIntent.getActivity(
                this, 0, open,
                PendingIntent.FLAG_IMMUTABLE |
                        PendingIntent.FLAG_UPDATE_CURRENT));

        tun = b.establish();

        if (tun == null) {
            throw new IOException(
                    "Разрешение на VPN не выдано или его отозвали");
        }
    }

    private void startTproxy() throws IOException {
        String yml =
                "tunnel:\n  mtu: " + MTU +
                "\n  ipv4: 198.18.0.1\n  ipv6: 'fc00::1'\n" +
                "socks5:\n  port: " + session.socks +
                "\n  address: 127.0.0.1\n  udp: 'udp'\n" +
                "misc:\n  task-stack-size: 81920\n" +
                "  connect-timeout: 8000\n" +
                "  tcp-read-write-timeout: 300000\n" +
                "  udp-read-write-timeout: 60000\n" +
                "  log-level: warn\n";

        File f = new File(getFilesDir(), "tproxy.yml");

        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(yml.getBytes(StandardCharsets.UTF_8));
        }

        if (!TProxyService.TProxyStartService(
                f.getAbsolutePath(), tun.getFd())
                || !TProxyService.TProxyIsRunning()) {
            throw new IOException("Не удалось запустить tun2socks");
        }
    }

    private void startTicker() {
        lastUp = 0;
        lastDown = 0;

        ticker = Executors.newSingleThreadScheduledExecutor();

        ticker.scheduleWithFixedDelay(() -> {
            try {
                long[] s = TProxyService.TProxyGetStats();

                if (s == null || s.length < 4) return;

                Bus.up = s[1];
                Bus.down = s[3];

                long du = Math.max(0, s[1] - lastUp);
                long dd = Math.max(0, s[3] - lastDown);

                lastUp = s[1];
                lastDown = s[3];

                if (Bus.ON.equals(Bus.state)) {
                    update("↓ " + rate(dd) + "   ↑ " + rate(du),
                            session == null ? "" : session.name);
                }

            } catch (Throwable ignored) {
            }
        }, 1, 1, TimeUnit.SECONDS);
    }

    private static String rate(long b) {
        if (b < 1024) return b + " Б/с";

        if (b < 1024 * 1024) {
            return String.format(
                    java.util.Locale.US,
                    "%.0f КБ/с", b / 1024.0);
        }

        return String.format(
                java.util.Locale.US,
                "%.1f МБ/с", b / 1048576.0);
    }

    private void registerNetwork() {
        ConnectivityManager cm =
                getSystemService(ConnectivityManager.class);

        if (cm == null) return;

        lastNet = null;
        needRestart = false;

        netCb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onCapabilitiesChanged(
                    Network n, NetworkCapabilities caps) {

                if (caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_VPN)) return;

                final int myGen = gen;

                submit(() -> {
                    if (!wanted || myGen != gen) return;

                    boolean changed =
                            (lastNet != null && !lastNet.equals(n))
                            || (lastNet == null && needRestart);

                    lastNet = n;

                    if (!changed) return;

                    needRestart = false;

                    if (Bus.BLOCKED.equals(Bus.state)) {
                        reconnect(myGen);
                    } else if (xray != null) {
                        xray.process.destroy();
                    }
                });
            }

            @Override
            public void onLost(Network n) {
                submit(() -> {
                    if (n.equals(lastNet)) {
                        lastNet = null;
                        needRestart = true;
                    }
                });
            }
        };

        try {
            cm.registerDefaultNetworkCallback(netCb);
        } catch (Exception e) {
            netCb = null;
        }
    }

    private void submit(Runnable task) {
        if (destroying) return;

        try {
            exec.execute(task);
        } catch (RejectedExecutionException ignored) {
            // Служба уже завершается.
        }
    }

    private void teardown() {
        ConnectivityManager cm =
                getSystemService(ConnectivityManager.class);

        if (netCb != null && cm != null) {
            try {
                cm.unregisterNetworkCallback(netCb);
            } catch (Exception ignored) {
            }
        }

        netCb = null;

        if (ticker != null) {
            ticker.shutdownNow();
            ticker = null;
        }

        try {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService();
            }
        } catch (Throwable ignored) {
        }

        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }

        XrayProcess x = xray;
        xray = null;

        if (x != null) {
            x.kill();
        }

        new File(getFilesDir(), "run.json").delete();
        Bus.httpPort = 0;
    }

    @Override
    public void onRevoke() {
        wanted = false;
        gen++;

        submit(() -> {
            teardown();
            Bus.set(Bus.OFF, "revoked");

            main.post(() -> {
                stopForeground(true);
                stopSelf();
            });
        });

        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        wanted = false;
        gen++;
        destroying = true;

        // Все ранее поставленные задачи завершаются
        // перед финальной очисткой ресурсов.
        try {
            exec.execute(() -> {
                teardown();
                Bus.set(Bus.OFF, null);
            });
        } catch (RejectedExecutionException ignored) {
        }

        exec.shutdown();
        super.onDestroy();
    }

    private Notification text(String title, String sub) {
        NotificationManager nm =
                getSystemService(NotificationManager.class);

        if (nm.getNotificationChannel(CHANNEL) == null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL,
                    "Состояние VPN",
                    NotificationManager.IMPORTANCE_LOW);

            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }

        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP |
                        Intent.FLAG_ACTIVITY_NEW_TASK);

        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, open,
                PendingIntent.FLAG_IMMUTABLE |
                        PendingIntent.FLAG_UPDATE_CURRENT);

        Intent stop = new Intent(this, MeterVpnService.class)
                .setAction(ACTION_STOP);

        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stop,
                PendingIntent.FLAG_IMMUTABLE |
                        PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder nb =
                new Notification.Builder(this, CHANNEL)
                        .setSmallIcon(R.drawable.ic_stat_vpn)
                        .setContentTitle("MeterVPN · " + title)
                        .setOngoing(true)
                        .setOnlyAlertOnce(true)
                        .setCategory(Notification.CATEGORY_SERVICE)
                        .setContentIntent(openPi)
                        .addAction(
                                new Notification.Action.Builder(
                                        Icon.createWithResource(
                                                this,
                                                R.drawable.ic_stat_vpn),
                                        "Отключить",
                                        stopPi).build());

        if (sub != null && !sub.isEmpty()) {
            nb.setContentText(sub);
        }

        if (Build.VERSION.SDK_INT >= 31) {
            nb.setForegroundServiceBehavior(
                    Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }

        return nb.build();
    }

    private void notifyForeground(Notification n) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                    NOTIF_ID,
                    n,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }
    }

    private void update(String title, String sub) {
        String key = title + "|" + sub;

        if (key.equals(lastText)) return;

        lastText = key;

        try {
            getSystemService(NotificationManager.class)
                    .notify(NOTIF_ID, text(title, sub));
        } catch (Exception ignored) {
        }
    }
}
