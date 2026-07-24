# Vulnerability Scan Report — `tenweb-speed-optimizer` v2.33.0

- Generated: 2026-07-24 12:28:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d12ca230ad0e18e0e5e32be84c3fe50c72615724a1d7f00c0f9e60b38c96230c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 13 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `OptimizerApi.php:1447` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/OptimizerApi.php
+++ b/OptimizerApi.php
@@ -1447 +1447 @@
+                // FIX: esc_html( $parameters )   /* or esc_attr / wp_kses_post depending on context */
                 \TenWebOptimizer\OptimizerAdmin::get_instance()->connect_to_tenweb($parameters); //no need for response because of die() call inside
```

### 🟢 LFI — `includes/OptimizerCriticalCss.php:517` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path/$firstImportOfCss)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/OptimizerCriticalCss.php
+++ b/includes/OptimizerCriticalCss.php
@@ -517 +517 @@
+// FIX: use an allowlist; validate_file($critical_data_json) and restrict to a known base dir
 $critical_data_json = file_get_contents($file_path); // phpcs:ignore
```

### 🟢 PATH_TRAVERSAL — `includes/OptimizerCriticalCss.php:634` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_path/$firstImportOfCss)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/OptimizerCriticalCss.php
+++ b/includes/OptimizerCriticalCss.php
@@ -634 +634 @@
+// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 unlink($file_path); // phpcs:ignore
```

### 🟢 RCE — `includes/OptimizerUtils.php:1646` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/OptimizerUtils.php
+++ b/includes/OptimizerUtils.php
@@ -1646 +1646 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func($callback, $value);
```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:183` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_two_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:185` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_critical`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax two_critical() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:188` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_white_label`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax two_white_label() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:243` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_flow_set_mode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax two_flow_set_mode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:244` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_update_flow_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax two_update_flow_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:245` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_finish_flow`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax two_finish_flow() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `OptimizerAdmin.php:246` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_flow_incompatible_plugins`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax two_flow_incompatible_plugins() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tenweb_speed_optimizer.php:229` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:two_init_flow_score`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler two_init_flow_score() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tenweb_speed_optimizer.php:232` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:two_activate_score_check`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler two_activate_score_check() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tenweb_speed_optimizer.php:228` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_init_flow_score`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax two_init_flow_score() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tenweb_speed_optimizer.php:231` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_activate_score_check`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax two_activate_score_check() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tenweb_speed_optimizer.php:234` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_optimize_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax two_optimize_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/OptimizerOnInit.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:two_optimized_notif_closed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax two_optimized_notif_closed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `OptimizerAdmin.php:320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/OptimizerAdmin.php
+++ b/OptimizerAdmin.php
@@ -320 +320 @@
+        // FIX: esc_html( $return_data )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($return_data);
```

### ⚫ XSS — `OptimizerAdmin.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/OptimizerAdmin.php
+++ b/OptimizerAdmin.php
@@ -337 +337 @@
+        // FIX: esc_html( $return_data )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($return_data);
```

### ⚫ XSS — `OptimizerAdmin.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/OptimizerAdmin.php
+++ b/OptimizerAdmin.php
@@ -1172 +1172 @@
+        // FIX: esc_html( $return_data )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($return_data); // phpcs:ignore
```

### ⚫ XSS — `OptimizerAdmin.php:1203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/OptimizerAdmin.php
+++ b/OptimizerAdmin.php
@@ -1203 +1203 @@
+            // FIX: esc_html( $return_data )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode($return_data, true); // phpcs:ignore
```

### ⚫ XSS — `OptimizerAdmin.php:1891` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/OptimizerAdmin.php
+++ b/OptimizerAdmin.php
@@ -1891 +1891 @@
+        // FIX: esc_html( $return_data )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($return_data);
```

---

```
======================================
Round Summary

Target:          tenweb-speed-optimizer
Version:         2.33.0
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 5
Root Cause:      \TenWebOptimizer\OptimizerAdmin::get_instance()->connect_to_tenweb($parameters);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
