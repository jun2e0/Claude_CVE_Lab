# Vulnerability Scan Report — `riovizual` v3.0.2

- Generated: 2026-07-25 02:41:30Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `3c4ad8c1a4c28089cced2e96e761f1a78148bbf14ae478461ce7b448d6930f86`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `includes/PostTypes/TablesList.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/PostTypes/TablesList.php
+++ b/includes/PostTypes/TablesList.php
@@ -105 +105 @@
+            // FIX: esc_html( $_GET['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_status" value="' . esc_attr($_GET['post_status']) . '">';
```

### ⚫ XSS — `includes/PostTypes/TablesList.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/PostTypes/TablesList.php
+++ b/includes/PostTypes/TablesList.php
@@ -231 +231 @@
+            // FIX: esc_html( $_GET['trashed'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="updated notice is-dismissible"><p>' . sprintf( __('%s item(s) moved to Trash.', 'riovizual'), intval($_GET['trashed']) ) . '</p></div>';
```

### ⚫ XSS — `includes/PostTypes/TablesList.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/PostTypes/TablesList.php
+++ b/includes/PostTypes/TablesList.php
@@ -236 +236 @@
+            // FIX: esc_html( $_GET['deleted'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="updated notice is-dismissible"><p>' . sprintf( __('%s item(s) permanently deleted.', 'riovizual'), intval($_GET['deleted']) ) . '</p></div>';
```

### ⚫ XSS — `includes/PostTypes/TablesList.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/PostTypes/TablesList.php
+++ b/includes/PostTypes/TablesList.php
@@ -241 +241 @@
+            // FIX: esc_html( $_GET['untrashed'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="updated notice is-dismissible"><p>' . sprintf( __('%s item(s) restored.', 'riovizual'), intval($_GET['untrashed']) ) . '</p></div>';
```

---

```
======================================
Round Summary

Target:          riovizual
Version:         3.0.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
