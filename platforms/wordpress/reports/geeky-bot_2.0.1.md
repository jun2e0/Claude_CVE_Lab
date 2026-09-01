# Vulnerability Scan Report — `geeky-bot` v2.0.1

- Generated: 2026-09-01 05:23:34Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39795cd9cca0e4a140666b1a149b7e0473696ae2e7cdaea387deec89d0218795`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/Admin/Menu.php:1030` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -1030 +1030 @@
+                // FIX: esc_html( $_GET['gb_knowledge_failed'] )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="notice <?php echo !empty($_GET['gb_knowledge_failed']) ? 'notice-warning' : 'notice-success'; ?> is-dismissible"><p>
```

### 🔶 AUTH_BYPASS — `includes/Services/ConversationInsightsService.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in decode_stored_array - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/Admin/Menu.php:1603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -1603 +1603 @@
+                // FIX: esc_html( $workspace )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="<?php echo esc_attr($workspace === 'conversations' ? 'is-active' : ''); ?>" href="<?php echo esc_url(admin_url('admin.php?page=geekybot-conversations&gb_view=conversations')); ?>">
```

### ⚫ XSS — `includes/Admin/Menu.php:1607` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu.php
+++ b/includes/Admin/Menu.php
@@ -1607 +1607 @@
+                // FIX: esc_html( $workspace )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="<?php echo esc_attr($workspace === 'review' ? 'is-active' : ''); ?>" href="<?php echo esc_url(admin_url('admin.php?page=geekybot-conversations&gb_view=review&gb_review_status=needs-review')); ?>">
```

---

```
======================================
Round Summary

Target:          geeky-bot
Version:         2.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      <div class="notice <?php echo !empty($_GET['gb_knowledge_failed']) ? 'notice-war
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
