# Vulnerability Scan Report — `better-click-to-tweet` v6.0.0

- Generated: 2026-07-29 01:28:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20845bd348f0069d39af9799ceb2e7e279d0263429481f2801b35aaf0632204b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/updater/BCTT_SL_Plugin_Updater.php:510` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updater/BCTT_SL_Plugin_Updater.php
+++ b/includes/updater/BCTT_SL_Plugin_Updater.php
@@ -510 +510 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array(
```

### 🟡 DESERIALIZE — `includes/updater/BCTT_SL_Plugin_Updater.php:523` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updater/BCTT_SL_Plugin_Updater.php
+++ b/includes/updater/BCTT_SL_Plugin_Updater.php
@@ -523 +523 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

## Cross-verified false positives

### ⚫ XSS — `includes/views/welcome/_welcome.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/welcome/_welcome.php
+++ b/includes/views/welcome/_welcome.php
@@ -25 +25 @@
-            action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" 
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
+            action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>"
```

---

```
======================================
Round Summary

Target:          better-click-to-tweet
Version:         6.0.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $request    = wp_remote_post( $this->api_url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
