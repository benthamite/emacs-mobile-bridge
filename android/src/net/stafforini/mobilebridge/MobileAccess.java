// SPDX-License-Identifier: GPL-3.0-or-later
package net.stafforini.mobilebridge;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.*;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.*;
import android.webkit.*;
import android.widget.TextView;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.concurrent.*;
import javax.net.ssl.HttpsURLConnection;
import org.json.*;

/** An origin-bound message channel. Never give web content keys or signed bytes. */
public final class MobileAccess {
  private static final String CONTROL = "interactive-v1", ALERTS = "alerts-v1";
  private final Activity owner;
  private final String service;
  private final ThreadPoolExecutor pool = new ThreadPoolExecutor(3, 3, 0L, TimeUnit.SECONDS,
      new ArrayBlockingQueue<>(12));
  private volatile WebMessagePort port;
  private volatile boolean unlocked, foreground;
  private volatile int generation;
  private String origin;
  private CancellationSignal prompt;
  private AlertDialog dialog;
  private boolean paired;

  public MobileAccess(Activity activity, String app) {
    owner = activity;
    service = app;
    owner.registerReceiver(lockReceiver, new IntentFilter(Intent.ACTION_SCREEN_OFF),
        Context.RECEIVER_NOT_EXPORTED);
  }

  private final BroadcastReceiver lockReceiver = new BroadcastReceiver() {
    @Override public void onReceive(Context c, Intent intent) { lock(); }
  };

  public void resume() {
    foreground = true;
    if (locked()) lock();
    else if (port != null) unlock();
  }

  public void pause() { foreground = false; }

  public void detach() {
    generation++;
    if (port != null) port.close();
    port = null;
    if (dialog != null) dialog.dismiss();
    dialog = null;
  }

  public void destroy() {
    owner.unregisterReceiver(lockReceiver);
    if (prompt != null) prompt.cancel();
    detach();
    pool.shutdownNow();
  }

  private boolean locked() {
    return owner.getSystemService(KeyguardManager.class).isDeviceLocked();
  }

  private void lock() {
    unlocked = false;
    detach();
    if (!owner.isFinishing()) owner.finishAndRemoveTask();
  }

  public void connect(WebView web, Uri home) {
    if (!"https".equals(home.getScheme()) || home.getUserInfo() != null
        || !"/".equals(home.getPath()) || !home.toString().equals(web.getUrl())) return;
    detach();
    origin = "https://" + home.getEncodedAuthority();
    WebMessagePort[] pair = web.createWebMessageChannel();
    port = pair[0];
    port.setWebMessageCallback(new WebMessagePort.WebMessageCallback() {
      @Override public void onMessage(WebMessagePort p, WebMessage m) {
        if (p != port) return;
        try {
          JSONObject request = new JSONObject(m.getData());
          int id = request.getInt("id");
          if (!foreground || !unlocked || locked()) {
            reply(id, error(409, "Refresh after returning")); return;
          }
          String path = request.getString("path");
          if (path.equals("lock")) { lock(); return; }
          if (path.equals("pair")) { pairDevice(id); return; }
          if (!path.matches("/api(/[a-z-]+)?(\\?[^#\\r\\n]*)?")) return;
          JSONObject op = new JSONObject().put("method", request.getString("method"))
              .put("path", path).put("body", request.getString("body"));
          dispatch(id, op, false);
        } catch (JSONException ignored) { /* Invalid page requests have no effect. */ }
      }
    });
    web.postWebMessage(new WebMessage("private-port", new WebMessagePort[]{pair[1]}),
        Uri.parse(origin));
    if (foreground) unlock();
  }

  private void unlock() {
    if (prompt != null || port == null || owner.isFinishing()) return;
    if (unlocked) { port.postMessage(new WebMessage("ready")); return; }
    prompt = new CancellationSignal();
    new BiometricPrompt.Builder(owner).setTitle("Unlock " + service)
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .setNegativeButton("Cancel", owner.getMainExecutor(), (d, w) -> lock())
        .build().authenticate(prompt, owner.getMainExecutor(),
            new BiometricPrompt.AuthenticationCallback() {
              @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                prompt = null;
                if (locked() || owner.isFinishing()) return;
                unlocked = true;
                if (port != null && foreground) unlock();
              }
              @Override public void onAuthenticationError(int code, CharSequence message) {
                prompt = null;
                if (!owner.isFinishing()) {
                  android.widget.Toast.makeText(owner, message, android.widget.Toast.LENGTH_LONG).show();
                  lock();
                }
              }
            });
  }

  private void pairDevice(int id) {
    if (dialog != null) { reply(id, error(409, "Review already open")); return; }
    show("Pair " + service, "Open the enrollment window in Emacs for this device. "
        + "Compare the code on both screens before approving.\n\nServer: " + origin,
        "Pair", () -> dispatch(id, null, false), () -> reply(id, error(409, "Pairing cancelled")));
  }

  private void show(String title, String text, String yes, Runnable accept, Runnable cancel) {
    AlertDialog box = new AlertDialog.Builder(owner).setTitle(title).setMessage(text)
        .setPositiveButton(yes, null).setNegativeButton("Cancel", (d, w) -> cancel.run())
        .setOnCancelListener(d -> cancel.run()).create();
    dialog = box;
    box.setOnDismissListener(d -> { if (dialog == box) dialog = null; });
    // A dialog follows the host activity's screenshot policy.
    int secure = WindowManager.LayoutParams.FLAG_SECURE;
    box.getWindow().setFlags(owner.getWindow().getAttributes().flags & secure, secure);
    box.show();
    TextView button = box.getButton(AlertDialog.BUTTON_POSITIVE);
    button.setFilterTouchesWhenObscured(true);
    button.setTooltipText(yes + " (Ctrl+Enter)");
    button.setOnClickListener(v -> {
      if (foreground && unlocked && !locked() && dialog == box) {
        dialog = null;
        box.dismiss();
        accept.run();
      }
    });
    box.setOnKeyListener((d, key, e) -> {
      if (key == KeyEvent.KEYCODE_ENTER && e.isCtrlPressed()) {
        if (e.getAction() == KeyEvent.ACTION_UP) button.performClick();
        return true;
      }
      if (key == KeyEvent.KEYCODE_ESCAPE) { box.cancel(); return true; }
      return false;
    });
  }

  private void dispatch(int id, JSONObject op, boolean approved) {
    int stamp = generation;
    String base = origin;
    try {
      pool.execute(() -> {
        try {
          if (!current(stamp)) throw new IOException();
          JSONObject response;
          if (op == null) {
            String keys = publicKey(CONTROL, true) + "\n" + publicKey(ALERTS, true);
            response = http(base, "/enroll", keys, null, null, null);
            if (response.getInt("status") == 200) {
              String code = sha(keys).substring(0, 12).toUpperCase(java.util.Locale.ROOT);
              if (!new JSONObject(response.getString("data")).getString("code").equals(code))
                throw new IOException("Incorrect comparison code");
            }
          } else {
            response = signed(base, service, CONTROL, op, () -> current(stamp));
          }
          owner.runOnUiThread(() -> receive(stamp, id, op, approved, response));
        } catch (Exception e) {
          owner.runOnUiThread(() -> {
            if (generation == stamp) reply(id, error(503, "Connection failed. Check the result before retrying."));
          });
        }
      });
    } catch (RejectedExecutionException busy) { reply(id, error(503, "Too many requests")); }
  }

  private boolean current(int stamp) {
    return generation == stamp && foreground && unlocked && !locked();
  }

  private void receive(int stamp, int id, JSONObject op, boolean approved, JSONObject response) {
    if (generation != stamp || port == null) return;
    if (!current(stamp)) { reply(id, error(409, "Refresh after returning")); return; }
    int status = response.optInt("status");
    if (op != null && status == 403 && paired) {
      android.widget.Toast.makeText(owner, "Access revoked. Pair again in Emacs.",
          android.widget.Toast.LENGTH_LONG).show();
      lock();
      return;
    }
    if (op != null && status == 200) paired = true;
    if (op == null && status == 200 && dialog == null) {
      try {
        String code = new JSONObject(response.getString("data")).getString("code");
        show("Compare on your Mac", code + "\n\nRun M-x emacs-mobile-access-confirm in Emacs. "
            + "Only approve if the app, device and code match. Then tap Continue.",
            "Continue", () -> reply(id, error(200, "Reload")), () -> reply(id, error(409, "Cancelled")));
        return;
      } catch (JSONException e) { reply(id, error(409, "Pair again")); return; }
    }
    if (status == 428 && !approved && op != null && dialog == null) {
      try {
        JSONObject plan = new JSONObject(response.getString("data"));
        op.put("approval", plan.getString("approval"));
        show(plan.getString("title"), plan.getString("text"), "Confirm",
            () -> { if (current(stamp)) dispatch(id, op, true); },
            () -> reply(id, error(409, "Cancelled")));
        return;
      } catch (JSONException ignored) { reply(id, error(409, "Invalid confirmation")); return; }
    }
    if (status == 428) response = error(409, "Finish the open confirmation first");
    reply(id, response);
  }

  private void reply(int id, JSONObject result) {
    try {
      if (port != null) port.postMessage(new WebMessage(result.put("id", id).toString()));
    } catch (JSONException ignored) { /* The caller has a request deadline. */ }
  }

  private static JSONObject error(int status, String text) {
    try {
      return new JSONObject().put("status", status)
          .put("data", new JSONObject().put("error", text).toString());
    } catch (JSONException e) { throw new IllegalStateException(e); }
  }

  private static KeyStore store() throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    return ks;
  }

  private static synchronized String publicKey(String alias, boolean create) throws Exception {
    KeyStore ks = store();
    if (!ks.containsAlias(alias)) {
      if (!create) return null;
      KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
      gen.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
          .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
          .setDigests(KeyProperties.DIGEST_SHA256)
          .setUnlockedDeviceRequired(alias.equals(CONTROL)).build());
      gen.generateKeyPair();
    }
    return Base64.encodeToString(ks.getCertificate(alias).getPublicKey().getEncoded(), Base64.NO_WRAP);
  }

  private static String sha(String data) throws Exception {
    byte[] bytes = MessageDigest.getInstance("SHA-256").digest(data.getBytes(StandardCharsets.UTF_8));
    StringBuilder out = new StringBuilder();
    for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
    return out.toString();
  }

  public static JSONObject alerts(Uri base, String service, String path) throws IOException {
    try {
      JSONObject op = new JSONObject().put("method", "GET").put("path", "/" + path).put("body", "");
      String origin = "https://" + base.getEncodedAuthority();
      if (!base.toString().equals(origin + "/") || base.getUserInfo() != null)
        throw new IOException("Invalid origin");
      JSONObject result = signed(origin, service, ALERTS, op, () -> true);
      if (result.getInt("status") != 200) throw new IOException("Pair the app");
      return new JSONObject(result.getString("data"));
    } catch (Exception e) { throw new IOException("Cannot read alerts", e); }
  }

  private static JSONObject signed(String origin, String service, String alias, JSONObject request,
                                   java.util.function.BooleanSupplier allowed) throws Exception {
    String key = publicKey(alias, false);
    if (key == null) return error(403, "Pair this app in Emacs");
    String challenge = new JSONObject(http(origin, "/challenge", null, null, null, null)
        .getString("data")).getString("challenge");
    String data = request.toString();
    Signature sig = Signature.getInstance("SHA256withECDSA");
    sig.initSign((PrivateKey) store().getKey(alias, null));
    sig.update(("mobile-v1\n" + service + "\n" + origin + "\n" + challenge + "\n" + sha(data))
        .getBytes(StandardCharsets.UTF_8));
    if (!allowed.getAsBoolean()) throw new IOException("No longer active");
    return http(origin, "/mobile", data, key, challenge,
        Base64.encodeToString(sig.sign(), Base64.NO_WRAP));
  }

  private static JSONObject http(String origin, String path, String data, String key,
                                 String challenge, String signature) throws Exception {
    HttpsURLConnection c = (HttpsURLConnection) new URL(origin + path).openConnection();
    c.setInstanceFollowRedirects(false);
    c.setConnectTimeout(8000);
    c.setReadTimeout(65000);
    c.setUseCaches(false);
    try {
      if (data != null) {
        byte[] bytes = data.getBytes(StandardCharsets.UTF_8);
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/json");
        if (key != null) {
          c.setRequestProperty("X-Mobile-Key", key);
          c.setRequestProperty("X-Mobile-Challenge", challenge);
          c.setRequestProperty("X-Mobile-Signature", signature);
        }
        c.setDoOutput(true);
        c.setFixedLengthStreamingMode(bytes.length);
        try (OutputStream out = c.getOutputStream()) { out.write(bytes); }
      }
      int code = c.getResponseCode();
      InputStream stream = code < 400 ? c.getInputStream() : c.getErrorStream();
      if (stream == null) return error(code, "Request failed");
      try (InputStream in = stream) {
        return new JSONObject().put("status", code)
            .put("version", c.getHeaderField("X-Agent-Remote-Version"))
            .put("data", new String(in.readAllBytes(), StandardCharsets.UTF_8));
      }
    } finally { c.disconnect(); }
  }
}
