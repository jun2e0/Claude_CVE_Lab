# Vulnerability Scan Report — `litespeed-cache` v7.8.1

- Generated: 2026-07-17 02:10:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4c550a197f30212ab59489f75eb00e3610253db9ee3d837b1e8f7bf8ba803a9`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| ⚪ needs_review | 8 |

> Knowledge base has 13 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `src/debug2.cls.php:683` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/debug2.cls.php
+++ b/src/debug2.cls.php
@@ -683 +683 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 readfile( $file );
```

### 🟡 XSS — `src/esi.cls.php:417` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/esi.cls.php
+++ b/src/esi.cls.php
@@ -417 +417 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 XSS — `src/esi.cls.php:764` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/esi.cls.php
+++ b/src/esi.cls.php
@@ -764 +764 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->sub_esi_block('admin-bar', 'adminbar', $params);
```

### 🟡 DESERIALIZE — `src/img-optm-pull.trait.php:107` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/img-optm-pull.trait.php
+++ b/src/img-optm-pull.trait.php
@@ -107 +107 @@
+// FIX: json_decode($v) OR unserialize($v, ['allowed_classes' => false])
 foreach ( maybe_unserialize( $v->b_optm_info ) as $k2 => $v2 ) {
```

### 🟡 DESERIALIZE — `src/media.cls.php:246` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/media.cls.php
+++ b/src/media.cls.php
@@ -246 +246 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = @maybe_unserialize( $v->meta_value );
```

### ⚪ XSS — `src/cloud-auth-callback.trait.php:97` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/cloud-auth-callback.trait.php
+++ b/src/cloud-auth-callback.trait.php
@@ -97 +97 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		self::debug( 'Parsing echo', $_POST );
```

### ⚪ LFI — `src/css.cls.php:599` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/css.cls.php
+++ b/src/css.cls.php
@@ -599 +599 @@
+		// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 		$post_data = \json_decode( file_get_contents( 'php://input' ), true );
```

### ⚪ LFI — `src/img-optm-pull.trait.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/img-optm-pull.trait.php
+++ b/src/img-optm-pull.trait.php
@@ -35 +35 @@
+		// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 		$post_data = \json_decode( file_get_contents( 'php://input' ), true );
```

### ⚪ XSS — `src/import.cls.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/import.cls.php
+++ b/src/import.cls.php
@@ -65 +65 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo $data;
```

### ⚪ LFI — `src/import.cls.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/import.cls.php
+++ b/src/import.cls.php
@@ -89 +89 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = file_get_contents($_FILES['ls_file']['tmp_name']);
```

### ⚪ LFI — `src/import.cls.php:93` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/import.cls.php
+++ b/src/import.cls.php
@@ -93 +93 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = file_get_contents($file);
```

### ⚪ LFI — `src/ucss.cls.php:554` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/ucss.cls.php
+++ b/src/ucss.cls.php
@@ -554 +554 @@
+		// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 		$post_data = \json_decode( file_get_contents( 'php://input' ), true );
```

### ⚪ LFI — `src/vpi.cls.php:142` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/vpi.cls.php
+++ b/src/vpi.cls.php
@@ -142 +142 @@
+		// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 		$post_data = \json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          litespeed-cache
Version:         7.8.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      readfile( $file );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
