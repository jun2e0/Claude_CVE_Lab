# Vulnerability Scan Report — `better-search` v4.3.2

- Generated: 2026-07-20 15:30:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2dba9d278f7ca39d268a2e5a720f0f084cae3e8d65c6207310f56c05158e4899`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-tracker.php:190` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-tracker.php
+++ b/includes/class-tracker.php
@@ -190 +190 @@
+// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 echo $str; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 RCE — `includes/admin/settings/class-metabox-api.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-metabox-api.php
+++ b/includes/admin/settings/class-metabox-api.php
@@ -198 +198 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_meta[ $id ] ) + allowlist
 $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
```

### 🔵 LFI — `includes/admin/class-tools-page.php:548` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-tools-page.php
+++ b/includes/admin/class-tools-page.php
@@ -548 +548 @@
+		// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 		$settings = (array) json_decode( file_get_contents( $import_file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-dashboard.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-dashboard.php
+++ b/includes/admin/class-dashboard.php
@@ -264 +264 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $data );
```

---

```
======================================
Round Summary

Target:          better-search
Version:         4.3.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo $str; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
