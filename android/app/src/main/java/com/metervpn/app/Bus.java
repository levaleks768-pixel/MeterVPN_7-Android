package com.metervpn.app;

import java.util.concurrent.CopyOnWriteArrayList;

/** Общее состояние VPN между службой и плагином. */
final class Bus {
    interface Listener { void onState(String state, String message); }

    static final String OFF = "off", CONNECTING = "connecting", ON = "on", RECONNECTING = "reconnecting", BLOCKED = "blocked";

    static volatile String state = OFF;
    static volatile String error = null;     // причина последней неудачи запуска
    static volatile int index = -1;
    static volatile int httpPort = 0;
    static volatile String fp = "";
    static volatile long up = 0, down = 0;

    private static final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();

    static void add(Listener l) { listeners.addIfAbsent(l); }
    static void remove(Listener l) { listeners.remove(l); }

    static void set(String s, String msg) {
        state = s;
        for (Listener l : listeners) { try { l.onState(s, msg); } catch (Throwable ignored) { } }
    }

    static void begin() { error = null; set(CONNECTING, null); }

    static void fail(String msg) { error = msg; up = 0; down = 0; set(OFF, msg); }
}
