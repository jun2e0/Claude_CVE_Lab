# Vulnerability Scan Report — `tracking-code-manager` v2.6.0

- Generated: 2026-07-24 13:26:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9729cb00be7465a9229b5c9fefb20bd1441dc4e064b9458d30016d47c5ba96d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/admin/metabox.php:195` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/metabox.php
+++ b/includes/admin/metabox.php
@@ -195 +195 @@
+			// FIX: use an allowlist; validate_file($snippet) and restrict to a known base dir
 			$snippet = tcmp_edit_snippet_array( $_POST, $snippet, 'include', true );
```

### 🔵 LFI — `includes/admin/metabox.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/metabox.php
+++ b/includes/admin/metabox.php
@@ -198 +198 @@
+				// FIX: use an allowlist; validate_file($snippet) and restrict to a known base dir
 				$snippet = tcmp_edit_snippet_array( $_POST, $snippet, 'include', false );
```

### 🔵 LFI — `includes/admin/metabox.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/metabox.php
+++ b/includes/admin/metabox.php
@@ -220 +220 @@
+		// FIX: use an allowlist; validate_file($snippet[ 'include' . $key_active ]) and restrict to a known base dir
 		$snippet[ 'include' . $key_active ] = 1;
```

### 🔵 LFI — `includes/admin/metabox.php:221` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/metabox.php
+++ b/includes/admin/metabox.php
@@ -221 +221 @@
+		// FIX: use an allowlist; validate_file($snippet[ 'include' . $key_array ]) and restrict to a known base dir
 		$snippet[ 'include' . $key_array ]  = array( $post_id );
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/metabox.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/metabox.php
+++ b/includes/admin/metabox.php
@@ -51 +51 @@
+			// FIX: esc_html( $snippet['name'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo esc_attr( $snippet['name'] ); ?>
```

---

```
======================================
Round Summary

Target:          tracking-code-manager
Version:         2.6.0
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $snippet = tcmp_edit_snippet_array( $_POST, $snippet, 'include', true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
