package com.metervpn.app;

import android.Manifest;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.webkit.WebView;

import androidx.activity.OnBackPressedCallback;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;

import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(MeterVpnPlugin.class);
        super.onCreate(savedInstanceState);

        // Рисуем под системными панелями и сами отступаем на их высоту (и на клавиатуру)
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        final View root = findViewById(android.R.id.content);
        root.setBackgroundColor(0xFF0A0A0A);
        ViewCompat.setOnApplyWindowInsetsListener(root, (v, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
            Insets ime = insets.getInsets(WindowInsetsCompat.Type.ime());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            // клавиатура не двигает экран: её высоту получает только интерфейс
            int kb = Math.round(Math.max(0, ime.bottom - bars.bottom) / getResources().getDisplayMetrics().density);
            if (getBridge() != null) getBridge().getWebView().evaluateJavascript("window.__mvIme&&window.__mvIme(" + kb + ")", null);
            return WindowInsetsCompat.CONSUMED;
        });
        WindowInsetsControllerCompat ctl = WindowCompat.getInsetsController(getWindow(), root);
        ctl.setAppearanceLightStatusBars(false);
        ctl.setAppearanceLightNavigationBars(false);

        // «Назад»: закрыть окно или вернуться на главную; на главной — свернуть, VPN продолжает работать
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                WebView wv = getBridge() == null ? null : getBridge().getWebView();
                if (wv == null) { moveTaskToBack(true); return; }
                wv.evaluateJavascript("(function(){try{return !!(window.__mvBack&&window.__mvBack())}catch(e){return false}})()",
                        v -> { if (!"true".equals(v)) moveTaskToBack(true); });
            }
        });

        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1001);
        }
    }
}
