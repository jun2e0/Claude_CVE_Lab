# Vulnerability Scan Report — `rabbit-loader` v3.1.1

- Generated: 2026-08-23 23:09:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a5c2cd82e9e84f9025b96a625b40e2a9db1831c5e6b4a125a2b7d093230f8a3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `inc/admin.php:277` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -277 +277 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(RabbitLoader_21_Core::getRLDomainV2() . 'domain/v2/reconnect-challenge/redeem', [
```

### 🟡 SSRF — `inc/util_wp.php:357` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/util_wp.php
+++ b/inc/util_wp.php
@@ -357 +357 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

### 🟡 XSS — `inc/util_wp.php:369` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/util_wp.php
+++ b/inc/util_wp.php
@@ -369 +369 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 print_r($response);
```

### 🟢 LFI — `inc/core/core.php:384` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $user_options); second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/core/core.php
+++ b/inc/core/core.php
@@ -384 +384 @@
+// FIX: use an allowlist; validate_file($user_options) and restrict to a known base dir
 $user_options = json_decode(file_get_contents($rl_user_options), true);
```

### 🟢 OPTIONS_WRITE — `inc/core/core.php:406` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $user_options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/core/core.php
+++ b/inc/core/core.php
@@ -406 +406 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('rabbit_loader_user_options', $user_options, true);
```

### 🟢 XSS — `inc/tab_settings.php:258` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/tab_settings.php
+++ b/inc/tab_settings.php
@@ -258 +258 @@
+// FIX: esc_html( $private_mode_val )   /* or esc_attr / wp_kses_post depending on context */
 <input class="form-check-input" type="checkbox" value="1" id="chk_private_mode" name="chk_private_mode" style="margin-top: 0.25em; vertical-align: top;" <?php echo $private_mode_val ? ' checked="checked" ' : ''; ?>>
```

### 🟢 XSS — `inc/tab_settings.php:266` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/tab_settings.php
+++ b/inc/tab_settings.php
@@ -266 +266 @@
+// FIX: esc_html( $purge_on_change )   /* or esc_attr / wp_kses_post depending on context */
 <input class="form-check-input" type="checkbox" value="1" id="chk_purge_on_change" name="chk_purge_on_change" style="margin-top: 0.25em; vertical-align: top;" <?php echo $purge_on_change ? ' checked="checked" ' : ''; ?>>
```

## Cross-verified false positives

### ⚫ XSS — `inc/tab_exclusions.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/tab_exclusions.php
+++ b/inc/tab_exclusions.php
@@ -77 +77 @@
+// FIX: esc_html( $exclude_patterns )   /* or esc_attr / wp_kses_post depending on context */
 <textarea class="form-control" rows="5" placeholder="e.g. /path/* without domain name" name="exclude_patterns"><?php echo $exclude_patterns; ?></textarea>
```

### ⚫ XSS — `inc/tab_exclusions.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/tab_exclusions.php
+++ b/inc/tab_exclusions.php
@@ -133 +133 @@
+// FIX: esc_html( $ignore_params )   /* or esc_attr / wp_kses_post depending on context */
 <textarea class="form-control" rows="5" placeholder="e.g. fbclid" name="ignore_params"><?php echo $ignore_params; ?></textarea>
```

### ⚫ LFI — `inc/admin.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -149 +149 @@
+            // FIX: use an allowlist; validate_file($json_body) and restrict to a known base dir
             $json_body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `inc/admin.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -192 +192 @@
+            // FIX: use an allowlist; validate_file($json_body) and restrict to a known base dir
             $json_body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `inc/admin.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -313 +313 @@
+            // FIX: use an allowlist; validate_file($json_body) and restrict to a known base dir
             $json_body = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          rabbit-loader
Version:         3.1.1
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 5
Root Cause:      $response = wp_remote_post(RabbitLoader_21_Core::getRLDomainV2() . 'domain/v2/re
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
