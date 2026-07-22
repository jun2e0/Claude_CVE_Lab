# Vulnerability Scan Report — `media-deduper` v1.5.9

- Generated: 2026-07-22 08:06:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99d61f728724144d50696a63dff26b402859d412aae4a61c577ff8525720a901`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/class-media-deduper.php:361` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-media-deduper.php
+++ b/inc/class-media-deduper.php
@@ -361 +361 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

## Cross-verified false positives

### ⚫ XSS — `inc/class-media-deduper.php:948` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-media-deduper.php
+++ b/inc/class-media-deduper.php
@@ -948 +948 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( admin_url( 'upload.php?page=media-deduper&tab=duplicates' ) ); ?>" class="nav-tab<?php echo ( 'duplicates' === $active_tab ? ' nav-tab-active' : '' ); ?>">Duplicates</a>
```

### ⚫ XSS — `inc/class-media-deduper.php:949` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-media-deduper.php
+++ b/inc/class-media-deduper.php
@@ -949 +949 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( admin_url( 'upload.php?page=media-deduper&tab=index' ) ); ?>" class="nav-tab<?php echo ( 'index' === $active_tab ? ' nav-tab-active' : '' ); ?>">Index</a>
```

---

```
======================================
Round Summary

Target:          media-deduper
Version:         1.5.9
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      echo $html;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
