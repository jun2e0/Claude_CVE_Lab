# Vulnerability Scan Report — `lead-form-builder` v2.2.4

- Generated: 2026-08-03 07:46:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0918c5e62397555c9cc4151c64bc2e2746341b6f6fd7e0da4290ee9fbb383984`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/lfb-import-export.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/lfb-import-export.php
+++ b/inc/lfb-import-export.php
@@ -24 +24 @@
+        // FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
         $json_content = file_get_contents( $_FILES['lfb_file_import']['tmp_name'] );
```

### 🟡 SSRF — `inc/ajax-functions.php:681` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-functions.php
+++ b/inc/ajax-functions.php
@@ -681 +681 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 DESERIALIZE — `inc/lf-install.php:121` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/lf-install.php
+++ b/inc/lf-install.php
@@ -121 +121 @@
+// FIX: json_decode($saved) OR unserialize($saved, ['allowed_classes' => false])
 $saved = maybe_unserialize( $colordata[0]->colorData );
```

### 🔵 XSS — `inc/ajax-functions.php:938` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-functions.php
+++ b/inc/ajax-functions.php
@@ -938 +938 @@
+        // FIX: esc_html( $lfbDb )   /* or esc_attr / wp_kses_post depending on context */
         echo $lfbDb->lfb_colors_insert_update( $fid, $serialize );
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `inc/ajax-functions.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-functions.php
+++ b/inc/ajax-functions.php
@@ -262 +262 @@
+// FIX: json_decode($form_data) OR unserialize($form_data, ['allowed_classes' => false])
 $form_data = maybe_unserialize( $results->form_data );
```

### ⚫ DESERIALIZE — `inc/ajax-functions.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-functions.php
+++ b/inc/ajax-functions.php
@@ -378 +378 @@
+// FIX: json_decode($form_data) OR unserialize($form_data, ['allowed_classes' => false])
 $form_data = maybe_unserialize($form_data);
```

### ⚫ DESERIALIZE — `inc/ajax-functions.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-functions.php
+++ b/inc/ajax-functions.php
@@ -513 +513 @@
+// FIX: json_decode($form_data) OR unserialize($form_data, ['allowed_classes' => false])
 $form_data = maybe_unserialize($form_data);
```

### ⚫ DESERIALIZE — `inc/ajax-functions.php:857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-functions.php
+++ b/inc/ajax-functions.php
@@ -857 +857 @@
+// FIX: json_decode($multidata) OR unserialize($multidata, ['allowed_classes' => false])
 $multidata  = ( $row && $row->multiData ) ? maybe_unserialize( $row->multiData ) : array();
```

---

```
======================================
Round Summary

Target:          lead-form-builder
Version:         2.2.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      $json_content = file_get_contents( $_FILES['lfb_file_import']['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
