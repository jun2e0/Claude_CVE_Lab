# Vulnerability Scan Report — `serbian-transliteration` v2.5.5

- Generated: 2026-07-27 02:44:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a7f18116d9e3e1529902bb995ac2c565c204e2683a9314fea90839b7c6a9e47`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `classes/init.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/init.php
+++ b/classes/init.php
@@ -160 +160 @@
+            // FIX: strip CR/LF and sanitize before header( $request )
             Transliteration_Utilities::setcookie((string) $request);
```

### 🟢 HEADER_INJECTION — `classes/utilities.php:629` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $expire/$val)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/utilities.php
+++ b/classes/utilities.php
@@ -629 +629 @@
+// FIX: strip CR/LF and sanitize before header( $val )
 setcookie('rstr_script', $val, ['expires' => $expire, 'path' => COOKIEPATH, 'domain' => COOKIE_DOMAIN]);
```

### 🟢 SQLI — `classes/utilities.php:1230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/utilities.php
+++ b/classes/utilities.php
@@ -1230 +1230 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $slug )   /* never interpolate raw */
 if (!empty($slug) && $post_id = $wpdb->get_var(
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/tools.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rstr_run_permalink_transliteration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax permalink_transliteration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `classes/tools.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/tools.php
+++ b/classes/tools.php
@@ -81 +81 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
             $total = isset($_POST['total']) ? absint($_POST['total']) : absint($wpdb->get_var(sprintf("SELECT COUNT(1) FROM `%s` WHERE %s AND `post_type` NOT LIKE 'revision' AND TRIM(IFNULL(`post_name`,'')) <> '' AND `post_status` NOT LIKE 'trash'", $wpdb->posts, $post_type_query)));
```

---

```
======================================
Round Summary

Target:          serbian-transliteration
Version:         2.5.5
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      Transliteration_Utilities::setcookie((string) $request);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
