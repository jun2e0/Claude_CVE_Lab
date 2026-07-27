# Vulnerability Scan Report — `wp-expand-tabs-free` v3.1.6

- Generated: 2026-07-27 01:38:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd9c97be544f651b5515fe2382b4fb28fc2bdec3b7b2e5c9e27f00809bd8ca52`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `src/Lib/CSFramework/Classes/metabox.class.php:429` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Lib/CSFramework/Classes/metabox.class.php
+++ b/src/Lib/CSFramework/Classes/metabox.class.php
@@ -429 +429 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `src/Lib/CSFramework/Classes/metabox.class.php:436` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Lib/CSFramework/Classes/metabox.class.php
+++ b/src/Lib/CSFramework/Classes/metabox.class.php
@@ -436 +436 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `src/Lib/CSFramework/Classes/metabox.class.php:455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Lib/CSFramework/Classes/metabox.class.php
+++ b/src/Lib/CSFramework/Classes/metabox.class.php
@@ -455 +455 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `src/Lib/CSFramework/Classes/metabox.class.php:465` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Lib/CSFramework/Classes/metabox.class.php
+++ b/src/Lib/CSFramework/Classes/metabox.class.php
@@ -465 +465 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Core/Notices/ShapedPlugin_Offer_Banner.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:shapedplugin_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Core/Tools/ImportExport.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Core/Tools/ImportExport.php
+++ b/src/Core/Tools/ImportExport.php
@@ -134 +134 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $export, JSON_PRETTY_PRINT );
```

---

```
======================================
Round Summary

Target:          wp-expand-tabs-free
Version:         3.1.6
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
