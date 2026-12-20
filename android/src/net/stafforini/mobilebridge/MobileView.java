// SPDX-License-Identifier: GPL-3.0-or-later
package net.stafforini.mobilebridge;

import android.graphics.Insets;
import android.net.Uri;
import android.view.View;
import android.view.WindowInsets;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** Common WebView defaults. Each client owns navigation and authorization. */
public final class MobileView {
  private MobileView() {}

  public static void configure(View root, WebView web, boolean domStorage) {
    root.setOnApplyWindowInsetsListener((v, insets) -> {
      Insets i = insets.getInsets(WindowInsets.Type.systemBars()
          | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
      v.setPadding(i.left, i.top, i.right, i.bottom);
      return WindowInsets.CONSUMED;
    });

    WebSettings s = web.getSettings();
    s.setJavaScriptEnabled(true);
    s.setDomStorageEnabled(domStorage);
    s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
    s.setAllowFileAccess(false);
    s.setAllowContentAccess(false);
    s.setSupportMultipleWindows(false);
    s.setJavaScriptCanOpenWindowsAutomatically(false);
    s.setGeolocationEnabled(false);
    s.setSupportZoom(false);
    web.setDownloadListener((url, ua, disposition, mime, length) -> { });
  }

  private static int port(Uri u) {
    return u.getPort() != -1 ? u.getPort() : ("https".equalsIgnoreCase(u.getScheme()) ? 443 : 80);
  }

  /** Compare scheme, host and effective port. Reject credentials and opaque URLs. */
  public static boolean sameOrigin(Uri base, Uri url) {
    return valid(base) && valid(url)
        && base.getScheme().equalsIgnoreCase(url.getScheme())
        && base.getHost().equalsIgnoreCase(url.getHost())
        && port(base) == port(url);
  }

  private static boolean valid(Uri u) {
    if (u == null || !u.isHierarchical() || u.getEncodedUserInfo() != null
        || u.getHost() == null || u.getHost().isEmpty() || u.toString().contains("\\")
        || !("https".equalsIgnoreCase(u.getScheme()) || "http".equalsIgnoreCase(u.getScheme()))) {
      return false;
    }
    String canonical = u.getHost() + (u.getPort() == -1 ? "" : ":" + u.getPort());
    return canonical.equalsIgnoreCase(u.getEncodedAuthority()) && port(u) > 0 && port(u) <= 65535;
  }
}
