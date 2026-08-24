# Vulnerability Scan Report — `currency-switcher` v1.3.2

- Generated: 2026-08-24 12:22:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6a8a96fae4198ce4581c00195815f9e1e0cb51911f07ade97d531d97cd079d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `classes/smart-designer.php:144` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/smart-designer.php
+++ b/classes/smart-designer.php
@@ -144 +144 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpcs_sd_' . intval($_REQUEST['id']), $data);
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/rate_alert.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcs_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/rate_alert_old.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcs_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/GeoIp/GeoIp2IpCountryResolver.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler downloadDb is [NO-GUARD | HIGH] with guard=wp_ajax_wpcs_download_geoip_db and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `index.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -529 +529 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wpcs', $currencies);
```

### ⚫ OPTIONS_WRITE — `index.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -538 +538 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wpcs_settings', $all_settings);
```

### ⚫ OPTIONS_WRITE — `index.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -302 +302 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wpcs_settings', $_POST['wpcs_settings']);
```

### ⚫ XSS — `classes/smart-designer.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/smart-designer.php
+++ b/classes/smart-designer.php
@@ -33 +33 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die(json_encode($this->get(intval($_REQUEST['id']))));
```

### ⚫ XSS — `index.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -705 +705 @@
+                // FIX: esc_html( $sanitized_get_array )   /* or esc_attr / wp_kses_post depending on context */
                 wpcs_array_of_get = '<?php echo str_replace("'", "", json_encode($sanitized_get_array)); ?>';
```

### ⚫ XSS — `index.php:713` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpcs_special_ajax_mode)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `classes/rate_alert.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler manage_alert is [NO-GUARD | CRITICAL] with guard=wp_ajax_wpcs_manage_alert and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          currency-switcher
Version:         1.3.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 7
Root Cause:      update_option('wpcs_sd_' . intval($_REQUEST['id']), $data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
