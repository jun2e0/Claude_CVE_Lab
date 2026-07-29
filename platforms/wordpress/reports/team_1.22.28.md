# Vulnerability Scan Report — `team` v1.22.28

- Generated: 2026-07-29 06:51:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df5a682426e71ae3214b8f5fe5ab24d02bc3ab9b5f22f0d94bc418920908c96b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/functions-data-upgrade.php:671` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions-data-upgrade.php
+++ b/includes/functions-data-upgrade.php
@@ -671 +671 @@
+// FIX: use an allowlist; validate_file($json_obj) and restrict to a known base dir
 $json_obj = file_get_contents($source);
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/functions-data-upgrade.php:713` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions-data-upgrade.php
+++ b/includes/functions-data-upgrade.php
@@ -713 +713 @@
+// FIX: json_decode($post_id) OR unserialize($post_id, ['allowed_classes' => false])
 update_post_meta($post_id, $meta_key, unserialize($meta_value));
```

### ⚫ XSS — `includes/menu/settings.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/menu/settings.php
+++ b/includes/menu/settings.php
@@ -108 +108 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form method="post" action="<?php echo esc_url(str_replace('%7E', '~', esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])))); ?>">
```

---

```
======================================
Round Summary

Target:          team
Version:         1.22.28
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $json_obj = file_get_contents($source);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
