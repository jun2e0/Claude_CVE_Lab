# Vulnerability Scan Report — `add-to-home-screen-wp` v2.7.5

- Generated: 2026-08-06 04:12:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `52022fe907e2524d4d205747e6a0b89a94630987ed40f27f6b6038b256286338`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `add-to-home-screen-wp.php:1176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/add-to-home-screen-wp.php
+++ b/add-to-home-screen-wp.php
@@ -1176 +1176 @@
+                    // FIX: esc_html( $is_android )   /* or esc_attr / wp_kses_post depending on context */
                     var isAndroid = <?php echo $is_android ? 'true' : 'false'; ?>;
```

### 🟠 XSS — `add-to-home-screen-wp.php:1177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/add-to-home-screen-wp.php
+++ b/add-to-home-screen-wp.php
@@ -1177 +1177 @@
+                    // FIX: esc_html( $is_ios )   /* or esc_attr / wp_kses_post depending on context */
                     var isIOS = <?php echo $is_ios ? 'true' : 'false'; ?>;
```

### 🟢 OPTIONS_WRITE — `add-to-home-screen-wp.php:971` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/add-to-home-screen-wp.php
+++ b/add-to-home-screen-wp.php
@@ -971 +971 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return $is_network_activated ? update_site_option($key, $value) : update_option($key, $value);
```

## Cross-verified false positives

### ⚫ XSS — `add-to-home-screen-wp.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-to-home-screen-wp.php
+++ b/add-to-home-screen-wp.php
@@ -1172 +1172 @@
+                    // FIX: esc_html( $is_chrome )   /* or esc_attr / wp_kses_post depending on context */
                     console.log('ATHSWP: Attempting to show balloon - isChrome: <?php echo $is_chrome ? 'true' : 'false'; ?>, isIOS: <?php echo $is_ios ? 'true' : 'false'; ?>, isAndroid: <?php echo $is_android ? 'true' : 'false'; ?>, enableBalloonIOS: <?php echo json_encode($enable_balloon_ios_frontend); ?>');
```

---

```
======================================
Round Summary

Target:          add-to-home-screen-wp
Version:         2.7.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      var isAndroid = <?php echo $is_android ? 'true' : 'false'; ?>;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
