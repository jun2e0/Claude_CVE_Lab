# Vulnerability Scan Report — `geeky-bot` v2.0.0-beta.1

- Generated: 2026-07-25 12:18:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33e71a290fdd3ce5620add290fe83c2f40c1e610b5ad7503579164f369d25bfe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/Admin/Menu.php:1019` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -1019 +1019 @@
+                // FIX: esc_html( $_GET['gb_knowledge_failed'] )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="notice <?php echo !empty($_GET['gb_knowledge_failed']) ? 'notice-warning' : 'notice-success'; ?> is-dismissible"><p>
```

## Cross-verified false positives

### ⚫ XSS — `includes/Admin/Menu.php:1592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -1592 +1592 @@
+                // FIX: esc_html( $workspace )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="<?php echo esc_attr($workspace === 'conversations' ? 'is-active' : ''); ?>" href="<?php echo esc_url(admin_url('admin.php?page=geekybot-conversations&gb_view=conversations')); ?>">
```

### ⚫ XSS — `includes/Admin/Menu.php:1596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -1596 +1596 @@
+                // FIX: esc_html( $workspace )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="<?php echo esc_attr($workspace === 'review' ? 'is-active' : ''); ?>" href="<?php echo esc_url(admin_url('admin.php?page=geekybot-conversations&gb_view=review&gb_review_status=needs-review')); ?>">
```

---

```
======================================
Round Summary

Target:          geeky-bot
Version:         2.0.0-beta.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      <div class="notice <?php echo !empty($_GET['gb_knowledge_failed']) ? 'notice-war
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
