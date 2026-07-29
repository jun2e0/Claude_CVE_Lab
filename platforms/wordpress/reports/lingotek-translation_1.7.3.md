# Vulnerability Scan Report — `lingotek-translation` v1.7.3

- Generated: 2026-07-29 04:01:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66a1b7f9c29a7f25c397991476d55b2dbe0b09104c379331f06c623aed3206c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/import.php:58` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/import.php
+++ b/admin/import.php
@@ -58 +58 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 require $filename;
```

### 🟡 LFI — `admin/view-manage.php:48` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/view-manage.php
+++ b/admin/view-manage.php
@@ -48 +48 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 require $filename;
```

### 🟡 LFI — `admin/view-tutorial.php:53` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/view-tutorial.php
+++ b/admin/view-tutorial.php
@@ -53 +53 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 require $filename;
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lingotek_authorization_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lingotek_authorization_action() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `include/dashboard.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/include/dashboard.php
+++ b/include/dashboard.php
@@ -87 +87 @@
+				// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 				$body = file_get_contents( 'php://input' );
```

### ⚫ XSS — `admin/import.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/import.php
+++ b/admin/import.php
@@ -42 +42 @@
+		   		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		   		href="admin.php?page=<?php echo esc_attr( sanitize_text_field( $_GET['page'] ) ); ?>&amp;sm=<?php echo esc_attr( $menu_item_key_sanitized ); ?>">
```

### ⚫ XSS — `admin/view-manage.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/view-manage.php
+++ b/admin/view-manage.php
@@ -33 +33 @@
+		   // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		   href="admin.php?page=<?php echo esc_attr( sanitize_text_field( $_GET['page'] ) ); ?>&amp;sm=<?php echo esc_attr( $menu_item_key_sanitized ); ?>">
```

### ⚫ XSS — `admin/view-tutorial.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/view-tutorial.php
+++ b/admin/view-tutorial.php
@@ -37 +37 @@
+	   // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	   href="admin.php?page=<?php echo esc_attr( sanitize_text_field( $_GET['page'] ) ); ?>&sm=<?php echo esc_attr( $menu_item_key_sanitized ); ?>">
```

---

```
======================================
Round Summary

Target:          lingotek-translation
Version:         1.7.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      require $filename;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
