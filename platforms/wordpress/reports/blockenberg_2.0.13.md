# Vulnerability Scan Report — `blockenberg` v2.0.13

- Generated: 2026-09-16 04:15:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c3985027b5fe7c8e0b77e76bae6c36f20da09d94a7b11245d4eb80446e7869af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `assets/php/ai-assistant.php:605` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/assets/php/ai-assistant.php
+++ b/assets/php/ai-assistant.php
@@ -605 +605 @@
+    // FIX: use an allowlist; validate_file($params['usage']) and restrict to a known base dir
     if ( ! empty( $params['usage']['include'] ) ) {
```

### 🟢 FILE_DELETE — `assets/php/ai-external-media.php:121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_attachment

**Suggested fix (diff):**

```diff
--- a/assets/php/ai-external-media.php
+++ b/assets/php/ai-external-media.php
@@ -121 +121 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 if ( is_int( $attachment ) && $attachment > 0 ) { wp_delete_attachment( $attachment, true ); }
```

### 🔶 RCE — `assets/php/ai-conversations.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from REST-PARAM in bkbg_chat_change - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `assets/php/ai-assistant.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/php/ai-assistant.php
+++ b/assets/php/ai-assistant.php
@@ -210 +210 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://openrouter.ai/api/v1/key', array(
```

### ⚫ PATH_TRAVERSAL — `assets/php/ai-external-media.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/assets/php/ai-external-media.php
+++ b/assets/php/ai-external-media.php
@@ -103 +103 @@
+        // FIX: sanitize_file_name( basename( $temp ) ) + base-dir containment check
         if ( ! $temp || file_put_contents( $temp, $bytes ) !== strlen( $bytes ) ) { throw new RuntimeException( 'Could not write the image upload.' ); }
```

### ⚫ FILE_UPLOAD — `assets/php/ai-external-media.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches media_handle_sideload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/assets/php/ai-external-media.php
+++ b/assets/php/ai-external-media.php
@@ -105 +105 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $attachment = media_handle_sideload( array( 'name' => $filename, 'tmp_name' => $temp, 'error' => 0, 'size' => strlen( $bytes ) ), $s['post'], $meta['title'] ?: 'Generated image' );
```

### ⚫ LFI — `assets/php/admin-dashboard.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/assets/php/admin-dashboard.php
+++ b/assets/php/admin-dashboard.php
@@ -113 +113 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw = file_get_contents( $json_path );
```

---

```
======================================
Round Summary

Target:          blockenberg
Version:         2.0.13
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      if ( ! empty( $params['usage']['include'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
