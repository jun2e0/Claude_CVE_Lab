# Vulnerability Scan Report — `gt3-photo-video-gallery` v2.7.7.30

- Generated: 2026-07-22 09:52:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d60dfca0cdeb6aff349fd148130d5e0c54b9ae9e3a50fdcb69db2f89cb4977c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `core/deprecated/GT3_EDD_SL_Plugin_Updater.php:452` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/deprecated/GT3_EDD_SL_Plugin_Updater.php
+++ b/core/deprecated/GT3_EDD_SL_Plugin_Updater.php
@@ -452 +452 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `core/deprecated/GT3_EDD_SL_Plugin_Updater.php:460` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/deprecated/GT3_EDD_SL_Plugin_Updater.php
+++ b/core/deprecated/GT3_EDD_SL_Plugin_Updater.php
@@ -460 +460 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `core/deprecated/GT3_EDD_SL_Plugin_Updater.php:476` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/deprecated/GT3_EDD_SL_Plugin_Updater.php
+++ b/core/deprecated/GT3_EDD_SL_Plugin_Updater.php
@@ -476 +476 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🟢 RCE — `notice.php:135` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/notice.php
+++ b/notice.php
@@ -135 +135 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func(array( $this, $notice['action_callback'] ));
```

### ⚪ XSS — `core/usage/index.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/usage/index.php
+++ b/core/usage/index.php
@@ -68 +68 @@
+								// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 								nonce: "<?php echo $nonce ?>"
```

### ⚪ XSS — `core/usage/index.php:80` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/usage/index.php
+++ b/core/usage/index.php
@@ -80 +80 @@
+								// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 								nonce: "<?php echo $nonce ?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/deprecated/notice.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gt3pg_disable_notice_pro_required_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_ajax_gt3pg_disable_notice_pro_required_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/usage/index.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gt3_lite_usage_control`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enable_usage() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `core/deprecated/gt3pg_updater.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/deprecated/gt3pg_updater.php
+++ b/core/deprecated/gt3pg_updater.php
@@ -121 +121 @@
+							// FIX: esc_html( $_GET['sl_message'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<div class="error"><p>' . esc_html(urldecode( $_GET['sl_message'] )) . '</p></div>';
```

---

```
======================================
Round Summary

Target:          gt3-photo-video-gallery
Version:         2.7.7.30
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
