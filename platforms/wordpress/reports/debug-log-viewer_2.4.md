# Vulnerability Scan Report — `debug-log-viewer` v2.4

- Generated: 2026-07-27 06:18:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f0201de8e461dfdd673d72c4fafcaa0c5d14df0e1cfa84d614868a5b5bc32fbd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/controllers/LiveUpdatesController.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/controllers/LiveUpdatesController.php
+++ b/admin/controllers/LiveUpdatesController.php
@@ -43 +43 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->getUpdates($updates, $group_entries);
```

### ⚪ XSS — `front/views/pages/log-view.tpl.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/front/views/pages/log-view.tpl.php
+++ b/front/views/pages/log-view.tpl.php
@@ -15 +15 @@
+// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="tab-pane fade <?php echo (!isset($_GET['tab']) || $_GET['tab'] === 'log-view') ? 'show active' : ''; ?>"
```

## Cross-verified false positives

### ⚫ XSS — `front/views/pages/cleanup.tpl.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/front/views/pages/cleanup.tpl.php
+++ b/front/views/pages/cleanup.tpl.php
@@ -29 +29 @@
+// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="tab-pane fade <?php echo ( isset( $_GET['tab'] ) && sanitize_text_field( wp_unslash( $_GET['tab'] ) ) === 'cleanup' ) ? 'show active' : ''; ?>"
```

---

```
======================================
Round Summary

Target:          debug-log-viewer
Version:         2.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $this->getUpdates($updates, $group_entries);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
