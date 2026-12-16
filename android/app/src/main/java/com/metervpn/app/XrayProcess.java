package com.metervpn.app;

import android.content.Context;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;

/** Ядро Xray как отдельный процесс (libxray.so из каталога нативных библиотек приложения). */
final class XrayProcess {
    final Process process;
    private final StringBuilder log = new StringBuilder();

    private XrayProcess(Process p) { process = p; }

    synchronized String tail() {
        String s = log.toString().trim();
        String[] lines = s.split("\n");
        StringBuilder b = new StringBuilder();
        for (int i = Math.max(0, lines.length - 3); i < lines.length; i++) { if (b.length() > 0) b.append(' '); b.append(lines[i].trim()); }
        return b.toString();
    }

    private synchronized void append(String s) {
        log.append(s);
        if (log.length() > 3000) log.delete(0, log.length() - 1500);
    }

    boolean alive() { try { process.exitValue(); return false; } catch (IllegalThreadStateException e) { return true; } }

    void kill() {
        process.destroy();
        try {
            long end = System.currentTimeMillis() + 1500;
            while (alive() && System.currentTimeMillis() < end) Thread.sleep(50);
        } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        if (alive()) process.destroyForcibly();
    }

    static XrayProcess start(Context ctx, File configFile, int waitPort) throws IOException {
        File exe = new File(ctx.getApplicationInfo().nativeLibraryDir, "libxray.so");
        if (!exe.exists()) throw new IOException("В приложении нет ядра Xray (libxray.so). Соберите проект скриптом сборки заново");
        ProcessBuilder pb = new ProcessBuilder(exe.getAbsolutePath(), "run", "-c", configFile.getAbsolutePath());
        pb.directory(ctx.getFilesDir());
        pb.environment().put("XRAY_LOCATION_ASSET", ctx.getFilesDir().getAbsolutePath());
        pb.redirectErrorStream(true);
        final XrayProcess x = new XrayProcess(pb.start());
        Thread reader = new Thread(() -> {
            try (InputStream in = x.process.getInputStream()) {
                byte[] buf = new byte[1024]; int n;
                while ((n = in.read(buf)) > 0) x.append(new String(buf, 0, n, "UTF-8"));
            } catch (Exception ignored) { }
        }, "xray-log");
        reader.setDaemon(true);
        reader.start();

        long end = System.currentTimeMillis() + 8000;
        while (System.currentTimeMillis() < end) {
            if (!x.alive()) {
                try { reader.join(300); } catch (InterruptedException ignored) { }
                throw new IOException("Ядро завершилось: " + x.tail());
            }
            if (NetUtil.portOpen(waitPort)) return x;
            try { Thread.sleep(60); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
        }
        x.kill();
        throw new IOException("Ядро не запустилось за 8 секунд");
    }
}
