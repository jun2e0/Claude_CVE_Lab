# Vulnerability Scan Report — `meks-video-importer` v1.0.13

- Generated: 2026-08-18 02:23:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d2b05b644390c308900fce324ef674a6d0bae566cd58cda04441f4f0b5da24f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 6 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class.meks-video-importer-youtube.php:370` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-youtube.php
+++ b/includes/class.meks-video-importer-youtube.php
@@ -370 +370 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_get($url);
```

### 🔵 OPTIONS_WRITE — `includes/class.meks-video-importer-vimeo.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-vimeo.php
+++ b/includes/class.meks-video-importer-vimeo.php
@@ -90 +90 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('mvi-vimeo-client-id', $_POST['id']);
```

### 🔵 OPTIONS_WRITE — `includes/class.meks-video-importer-vimeo.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-vimeo.php
+++ b/includes/class.meks-video-importer-vimeo.php
@@ -91 +91 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('mvi-vimeo-client-secret', $_POST['secret']);
```

### 🔵 OPTIONS_WRITE — `includes/class.meks-video-importer-vimeo.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-vimeo.php
+++ b/includes/class.meks-video-importer-vimeo.php
@@ -96 +96 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('mvi-vimeo-client-id', $_POST['id']);
```

### 🔵 OPTIONS_WRITE — `includes/class.meks-video-importer-vimeo.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-vimeo.php
+++ b/includes/class.meks-video-importer-vimeo.php
@@ -97 +97 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('mvi-vimeo-client-secret', $_POST['secret']);
```

### 🔵 OPTIONS_WRITE — `includes/class.meks-video-importer-youtube.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-youtube.php
+++ b/includes/class.meks-video-importer-youtube.php
@@ -112 +112 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('mvi-youtube-api-key', $_POST['key']);
```

### 🔵 OPTIONS_WRITE — `includes/class.meks-video-importer-youtube.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-youtube.php
+++ b/includes/class.meks-video-importer-youtube.php
@@ -120 +120 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('mvi-youtube-api-key', $_POST['key']);
```

## Cross-verified false positives

### ⚫ SSRF — `includes/class.meks-video-importer-vimeo.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-vimeo.php
+++ b/includes/class.meks-video-importer-vimeo.php
@@ -291 +291 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url,
```

### ⚫ SSRF — `includes/class.meks-video-importer-vimeo.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class.meks-video-importer-vimeo.php
+++ b/includes/class.meks-video-importer-vimeo.php
@@ -318 +318 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url,
```

### ⚫ XSS — `partials/tabs.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/partials/tabs.php
+++ b/partials/tabs.php
@@ -3 +3 @@
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url(admin_url('tools.php?page=' . MEKS_VIDEO_IMPORTER_PAGE_SLUG . '&tab=templates')); ?>" class="nav-tab <?php echo meks_video_importer_selected($_GET['tab'], 'templates', 'nav-tab-active')?>">
```

### ⚫ XSS — `partials/tabs.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/partials/tabs.php
+++ b/partials/tabs.php
@@ -5 +5 @@
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url(admin_url('tools.php?page=' . MEKS_VIDEO_IMPORTER_PAGE_SLUG . '&tab=settings')); ?>" class="nav-tab <?php echo meks_video_importer_selected($_GET['tab'], 'settings', 'nav-tab-active')?> "><?php echo esc_html__('Settings', 'meks-video-importer'); ?></a>
```

### ⚫ XSS — `partials/import.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/import.php
+++ b/partials/import.php
@@ -171 +171 @@
+                // FIX: esc_html( $_GET['template'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" id="template_id" value="<?php echo esc_attr($_GET['template']); ?>">
```

### ⚫ XSS — `partials/tabs.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/tabs.php
+++ b/partials/tabs.php
@@ -2 +2 @@
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url(admin_url('tools.php?page=' . MEKS_VIDEO_IMPORTER_PAGE_SLUG)); ?>" class="nav-tab <?php echo !isset($_GET['tab']) || empty($_GET['tab']) ? 'nav-tab-active' : ''; ?>"><?php echo esc_html__('Import', 'meks-video-importer'); ?></a>
```

---

```
======================================
Round Summary

Target:          meks-video-importer
Version:         1.0.13
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      return wp_remote_get($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
