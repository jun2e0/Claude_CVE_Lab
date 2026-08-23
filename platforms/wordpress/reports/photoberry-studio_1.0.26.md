# Vulnerability Scan Report — `photoberry-studio` v1.0.26

- Generated: 2026-08-23 04:01:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86df83ba4758e2baa80e53dc820b5a53fee5526eed44a700da49082e094369d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/ajax-endpoints/ListClientsEndpoint.php:17` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/ajax-endpoints/ListClientsEndpoint.php
+++ b/includes/ajax-endpoints/ListClientsEndpoint.php
@@ -17 +17 @@
+		// FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
 		if (!empty($_GET['include'])) {
```

### 🔵 AUTH_BYPASS — `photoberry-studio.php:255` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches loose_secret_compare, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/photoberry-studio.php
+++ b/photoberry-studio.php
@@ -255 +255 @@
+								// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 								} else if ($password != sanitize_text_field(wp_unslash($_POST['password2']))) {
```

## Cross-verified false positives

### ⚫ LFI — `includes/ajax-endpoints/ListClientsEndpoint.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-endpoints/ListClientsEndpoint.php
+++ b/includes/ajax-endpoints/ListClientsEndpoint.php
@@ -19 +19 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			$include = array_map('intval', explode(',', sanitize_text_field($_GET['include'])));
```

### ⚫ XSS — `templates/photoberry-session.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/photoberry-session.php
+++ b/templates/photoberry-session.php
@@ -43 +43 @@
+            // FIX: esc_html( $isBothOther )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo(esc_url($isBothOther ? remove_query_arg('other') : add_query_arg('other', 1))); ?>" class="photoberry-studio-button photoberry-studio-button-secondary photoberry-studio-button-small photoberry-studio-button-session-view">
```

### ⚫ XSS — `templates/photoberry-session.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/photoberry-session.php
+++ b/templates/photoberry-session.php
@@ -44 +44 @@
+                // FIX: esc_html( $isBothOther )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo(esc_html(Config::get($isBothOther ? 'string_show_final_photos' : 'string_show_other_photos'))); ?>
```

---

```
======================================
Round Summary

Target:          photoberry-studio
Version:         1.0.26
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      if (!empty($_GET['include'])) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
