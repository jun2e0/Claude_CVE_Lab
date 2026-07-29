# Vulnerability Scan Report — `conditional-extra-fees-for-woocommerce` v1.1.62

- Generated: 2026-07-29 06:10:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be5e16e11fcb8b9893674f82a2be3d7efae90f1b795a811e44e0619ef9d32792`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `admin/selection_rules/rules/advance-shipping.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/selection_rules/rules/advance-shipping.php
+++ b/admin/selection_rules/rules/advance-shipping.php
@@ -171 +171 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ XSS — `admin/partials/addfeesRule.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/addfeesRule.php
+++ b/admin/partials/addfeesRule.php
@@ -9 +9 @@
+        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
         <strong class="h5 text-light"><?php echo isset($_GET['action']) && $_GET['action'] === 'edit' ?  esc_html__('Edit fee','conditional-extra-fees-woocommerce') : esc_html__('Add new fee','conditional-extra-fees-woocommerce'); ?></strong>
```

---

```
======================================
Round Summary

Target:          conditional-extra-fees-for-woocommerce
Version:         1.1.62
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
