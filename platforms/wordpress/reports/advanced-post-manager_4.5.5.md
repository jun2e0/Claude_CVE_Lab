# Vulnerability Scan Report — `advanced-post-manager` v4.5.5

- Generated: 2026-08-23 02:58:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10985104d4d5884ac8c4f518ef3d2a4665e4b520ea61d75dbde630f78268fa8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `lib/tribe-filters.class.php:527` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/tribe-filters.class.php
+++ b/lib/tribe-filters.class.php
@@ -527 +527 @@
+// FIX: json_decode($active) OR unserialize($active, ['allowed_classes' => false])
 $active = unserialize( $filterset->post_content ); //phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
```

### 🔵 CONTENT_DELETE — `lib/tribe-filters.class.php:627` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/tribe-filters.class.php
+++ b/lib/tribe-filters.class.php
@@ -627 +627 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			wp_delete_post( absint( $_POST['tribe-saved-filter-active'] ), true );
```

### 🔵 RCE — `lib/tribe-meta-box.php:921` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/tribe-meta-box.php
+++ b/lib/tribe-meta-box.php
@@ -921 +921 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $new ) + allowlist
 				$new = call_user_func( [ 'Tribe_Meta_Box_Validate', $field['validate_func'] ], $new );
```

### 🔵 RCE — `lib/tribe-meta-box.php:927` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/tribe-meta-box.php
+++ b/lib/tribe-meta-box.php
@@ -927 +927 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 				call_user_func( [ $this, 'save_field_' . $type ], $post_id, $field, $old, $new );
```

### ⚪ XSS — `lib/tribe-columns.class.php:595` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/tribe-columns.class.php
+++ b/lib/tribe-columns.class.php
@@ -595 +595 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		error_log( print_r( $data, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log, WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🔶 FILE_UPLOAD — `lib/tribe-meta-box.php:984` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_field_file (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-post-manager
Version:         4.5.5
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $active = unserialize( $filterset->post_content ); //phpcs:ignore WordPress.PHP.
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
