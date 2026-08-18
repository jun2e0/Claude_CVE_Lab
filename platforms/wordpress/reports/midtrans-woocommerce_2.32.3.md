# Vulnerability Scan Report — `midtrans-woocommerce` v2.32.3

- Generated: 2026-08-18 07:43:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46f88bc439e1f0f65ccd537ab35e418daeb3dafb18297650b556883c479bc115`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `class/class.midtrans-gateway-notif-handler.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/class.midtrans-gateway-notif-handler.php
+++ b/class/class.midtrans-gateway-notif-handler.php
@@ -42 +42 @@
+    // FIX: use an allowlist; validate_file($raw_notification) and restrict to a known base dir
     $raw_notification = json_decode(file_get_contents($input_source), true);
```

### 🟠 LFI — `class/class.midtrans-gateway-notif-handler.php:339` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/class.midtrans-gateway-notif-handler.php
+++ b/class/class.midtrans-gateway-notif-handler.php
@@ -339 +339 @@
+    // FIX: use an allowlist; validate_file($raw_notification) and restrict to a known base dir
     $raw_notification = json_decode(file_get_contents($input_source), true);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `class/class.midtrans-gateway-notif-handler.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/class/class.midtrans-gateway-notif-handler.php
+++ b/class/class.midtrans-gateway-notif-handler.php
@@ -62 +62 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $_COOKIE['wc_midtrans_last_order_finish_url'], home_url() ) )
       wp_redirect($_COOKIE['wc_midtrans_last_order_finish_url']);
```

---

```
======================================
Round Summary

Target:          midtrans-woocommerce
Version:         2.32.3
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $raw_notification = json_decode(file_get_contents($input_source), true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
