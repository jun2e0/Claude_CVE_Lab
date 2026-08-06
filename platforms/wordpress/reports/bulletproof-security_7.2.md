# Vulnerability Scan Report — `bulletproof-security` v7.2

- Generated: 2026-08-06 01:19:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46c6a2f2cd5b83c61be792c96ed25c19e9241ad497790ce3ece7a929f61fefd0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 9 |
| 🟢 likely_true_positive_dataflow | 18 |
| 🔵 inconclusive_authgated | 24 |
| ⚪ needs_review | 12 |
| ⚫ likely_false_positive | 68 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/system-info/system-info.php:1212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/system-info/system-info.php
+++ b/admin/system-info/system-info.php
@@ -1212 +1212 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response 	= wp_remote_get( $url );
```

### 🟢 OPTIONS_WRITE — `admin/core/core-custom-code.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -291 +291 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('bulletproof_security_options_customcode_UAEG', $UAEG_CC_Options);
```

### 🟢 OPTIONS_WRITE — `admin/core/core.php:1986` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -1986 +1986 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('bulletproof_security_options_mynotes', $MyNotes_Options);
```

### 🟢 XSS — `admin/mscan/mscan.php:1264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1264 +1264 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1327` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1327 +1327 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1333` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1333 +1333 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1339` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1339 +1339 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1376 +1376 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1439` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1439 +1439 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1445` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1445 +1445 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/mscan/mscan.php:1451` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1451 +1451 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2094` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2094 +2094 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2105 +2105 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2110` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2110 +2110 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2116` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2116 +2116 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2131 +2131 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2137 +2137 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2143 +2143 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🟢 XSS — `admin/wizard/wizard.php:2151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2151 +2151 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text;
```

### 🔵 XSS — `admin/core/core-custom-code.php:364` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -364 +364 @@
+    // FIX: esc_html( $bps_customcode_one )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt1" class="bps-text-area-custom-code" name="bps_customcode_one" tabindex="1"><?php echo $bps_customcode_one; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:376` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -376 +376 @@
+    // FIX: esc_html( $bps_customcode_server_signature )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt2" class="bps-text-area-custom-code" name="bps_customcode_server_signature" tabindex="2"><?php echo $bps_customcode_server_signature; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:393` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -393 +393 @@
+    // FIX: esc_html( $bps_customcode_directory_index )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt3" class="bps-text-area-custom-code" name="bps_customcode_directory_index" tabindex="3"><?php echo $bps_customcode_directory_index; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:410` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -410 +410 @@
+    // FIX: esc_html( $bps_customcode_server_protocol )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt4" class="bps-text-area-custom-code" name="bps_customcode_server_protocol" tabindex="4"><?php echo $bps_customcode_server_protocol; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:426` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -426 +426 @@
+    // FIX: esc_html( $bps_customcode_error_logging )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt5" class="bps-text-area-custom-code" name="bps_customcode_error_logging" tabindex="5"><?php echo $bps_customcode_error_logging; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:442` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -442 +442 @@
+    // FIX: esc_html( $bps_customcode_deny_dot_folders )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt6" class="bps-text-area-custom-code" name="bps_customcode_deny_dot_folders" tabindex="6"><?php echo $bps_customcode_deny_dot_folders; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:458` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -458 +458 @@
+    // FIX: esc_html( $bps_customcode_admin_includes )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt7" class="bps-text-area-custom-code" name="bps_customcode_admin_includes" tabindex="7"><?php echo $bps_customcode_admin_includes; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:474` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -474 +474 @@
+    // FIX: esc_html( $bps_customcode_wp_rewrite_start )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt8" class="bps-text-area-custom-code" name="bps_customcode_wp_rewrite_start" tabindex="8"><?php echo $bps_customcode_wp_rewrite_start; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:492` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -492 +492 @@
+    // FIX: esc_html( $bps_customcode_request_methods )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt9" class="bps-text-area-custom-code" name="bps_customcode_request_methods" tabindex="9"><?php echo $bps_customcode_request_methods; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:508` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -508 +508 @@
+    // FIX: esc_html( $bps_customcode_two )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt10" class="bps-text-area-custom-code" name="bps_customcode_two" tabindex="10"><?php echo $bps_customcode_two; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:524` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -524 +524 @@
+    // FIX: esc_html( $bps_customcode_timthumb_misc )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt11" class="bps-text-area-custom-code" name="bps_customcode_timthumb_misc" tabindex="11"><?php echo $bps_customcode_timthumb_misc; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:540` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -540 +540 @@
+    // FIX: esc_html( $bps_customcode_bpsqse )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt12" class="bps-text-area-custom-code" name="bps_customcode_bpsqse" tabindex="12"><?php echo $bps_customcode_bpsqse; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:559` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -559 +559 @@
+    // FIX: esc_html( $bps_customcode_wp_rewrite_end )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt12b" class="bps-text-area-custom-code" name="bps_customcode_wp_rewrite_end" tabindex="13"><?php echo $bps_customcode_wp_rewrite_end; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:582` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -582 +582 @@
+    // FIX: esc_html( $bps_customcode_deny_files )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt13" class="bps-text-area-custom-code" name="bps_customcode_deny_files" tabindex="14"><?php echo $bps_customcode_deny_files; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:598` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -598 +598 @@
+    // FIX: esc_html( $bps_customcode_three )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt14" class="bps-text-area-custom-code" name="bps_customcode_three" tabindex="15"><?php echo $bps_customcode_three; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:940` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -940 +940 @@
-    <textarea id="crypt15" class="bps-text-area-custom-code" name="bps_customcode_deny_files_wpa" tabindex="4"><?php echo $bps_customcode_deny_files_wpa; ?></textarea>    
+    // FIX: esc_html( $bps_customcode_deny_files_wpa )   /* or esc_attr / wp_kses_post depending on context */
+    <textarea id="crypt15" class="bps-text-area-custom-code" name="bps_customcode_deny_files_wpa" tabindex="4"><?php echo $bps_customcode_deny_files_wpa; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:952` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -952 +952 @@
+    // FIX: esc_html( $bps_customcode_one_wpa )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt16" class="bps-text-area-custom-code" name="bps_customcode_one_wpa" tabindex="4"><?php echo $bps_customcode_one_wpa; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:964` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -964 +964 @@
+    // FIX: esc_html( $bps_customcode_two_wpa )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt17" class="bps-text-area-custom-code" name="bps_customcode_two_wpa" tabindex="5"><?php echo $bps_customcode_two_wpa; ?></textarea>
```

### 🔵 XSS — `admin/core/core-custom-code.php:976` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-custom-code.php
+++ b/admin/core/core-custom-code.php
@@ -976 +976 @@
+    // FIX: esc_html( $bps_customcode_bpsqse_wpa )   /* or esc_attr / wp_kses_post depending on context */
     <textarea id="crypt18" class="bps-text-area-custom-code" name="bps_customcode_bpsqse_wpa" tabindex="4"><?php echo $bps_customcode_bpsqse_wpa; ?></textarea>
```

### 🔵 XSS — `admin/core/core.php:2015` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -2015 +2015 @@
+	// FIX: esc_html( $bps_my_notes )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea id="crypt20" class="bps-text-area-600x700" name="bps_my_notes" tabindex="1"><?php echo $bps_my_notes; ?></textarea>
```

### 🔵 XSS — `admin/db-backup-security/db-backup-security.php:1022` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1022 +1022 @@
+		// FIX: esc_html( $Tabledata )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<td><input type=\"checkbox\" id=\"dbbtables\" name=\"dbb[$Tabledata->Name]\" value=\"dbbtables\" class=\"dbbtablesALL\" $checked /></td>";
```

### 🔵 XSS — `admin/mscan/mscan.php:1112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1112 +1112 @@
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td><input type=\"checkbox\" id=\"mscandirs\" name=\"mscan[$key]\" value=\"\" class=\"MScanALL\" $checked /></td>";
```

### 🔵 XSS — `admin/mscan/mscan.php:1118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1118 +1118 @@
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<td><input type=\"checkbox\" id=\"mscandirs\" name=\"mscan[$key]\" value=\"1\" class=\"MScanALL\" $checked /></td>";
```

### 🔵 XSS — `includes/functions.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -236 +236 @@
+					// FIX: esc_html( $wp_admin_url )   /* or esc_attr / wp_kses_post depending on context */
 					var bpsPage = "<?php echo $wp_admin_url . 'admin.php?' . $_SERVER['QUERY_STRING']; ?>"
```

### ⚪ PATH_TRAVERSAL — `400.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/400.php
+++ b/400.php
@@ -113 +113 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `400.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/400.php
+++ b/400.php
@@ -131 +131 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `403.php:145` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/403.php
+++ b/403.php
@@ -145 +145 @@
+				// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 				if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `403.php:176` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/403.php
+++ b/403.php
@@ -176 +176 @@
+				// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 				if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `404.php:116` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/404.php
+++ b/404.php
@@ -116 +116 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `404.php:134` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/404.php
+++ b/404.php
@@ -134 +134 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `405.php:140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/405.php
+++ b/405.php
@@ -140 +140 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `405.php:171` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/405.php
+++ b/405.php
@@ -171 +171 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `410.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/410.php
+++ b/410.php
@@ -113 +113 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `410.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/410.php
+++ b/410.php
@@ -131 +131 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `admin/htaccess/bps-maintenance.php:101` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/htaccess/bps-maintenance.php
+++ b/admin/htaccess/bps-maintenance.php
@@ -101 +101 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite( $handle, $log_contents) === false ) {
```

### ⚪ PATH_TRAVERSAL — `isl-logout.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/isl-logout.php
+++ b/isl-logout.php
@@ -52 +52 @@
+		// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 		if ( fwrite( $handle, $log_contents) === false ) {
```

### 🔶 FILE_UPLOAD — `400.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:400.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `403.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:403.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `404.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:404.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `405.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:405.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `410.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:410.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `admin/htaccess/bps-maintenance.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:admin\htaccess\bps-maintenance.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `admin/maintenance/maintenance.php:1040` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in bpsPro_mmode_network_turn_on (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `admin/wizard/wizard-backup.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in bpsPro_root_precheck_download (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `isl-logout.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:isl-logout.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `admin/db-backup-security/db-backup-security.php:1526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1526 +1526 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rename_table )   /* never interpolate raw */
 $rename_table = $wpdb->query( "RENAME TABLE $Table->Name TO $new_table_name" );
```

### ⚫ FILE_UPLOAD — `admin/core/core-export-import.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-export-import.php
+++ b/admin/core/core-export-import.php
@@ -137 +137 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if ( move_uploaded_file($bps_tmp_file, $bps_uploaded_zip) ) {
```

### ⚫ FILE_UPLOAD — `admin/core/core-export-import.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core-export-import.php
+++ b/admin/core/core-export-import.php
@@ -199 +199 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			} else { // end if ( move_uploaded_file($bps_tmp_file, $bps_uploaded_zip) ) {
```

### ⚫ PATH_TRAVERSAL — `admin/core/core.php:929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -929 +929 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite($handle, $newcontent1) === false ) {
```

### ⚫ PATH_TRAVERSAL — `admin/core/core.php:1019` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -1019 +1019 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite($handle, $newcontent2) === false ) {
```

### ⚫ PATH_TRAVERSAL — `admin/core/core.php:1133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -1133 +1133 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite($handle, $newcontent4) === false ) {
```

### ⚫ PATH_TRAVERSAL — `admin/core/core.php:1223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -1223 +1223 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite($handle, $newcontent5) === false ) {
```

### ⚫ PATH_TRAVERSAL — `admin/core/core.php:1322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/core/core.php
+++ b/admin/core/core.php
@@ -1322 +1322 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			if ( fwrite($handle, $newcontent6) === false ) {
```

### ⚫ PATH_TRAVERSAL — `admin/db-backup-security/db-backup-security.php:1389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1389 +1389 @@
+			// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 			fwrite($handle, $newcontentdbb);
```

### ⚫ FILE_UPLOAD — `admin/mscan/mscan.php:1261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1261 +1261 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					if ( move_uploaded_file($file_tmp_name, $file_dest) ) {
```

### ⚫ FILE_UPLOAD — `admin/mscan/mscan.php:1373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -1373 +1373 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					if ( move_uploaded_file($file_tmp_name, $file_dest) ) {
```

### ⚫ PATH_TRAVERSAL — `admin/mscan/mscan.php:2299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/mscan/mscan.php
+++ b/admin/mscan/mscan.php
@@ -2299 +2299 @@
+		// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 		fwrite($handle, $newcontent_mscan);
```

### ⚫ PATH_TRAVERSAL — `admin/security-log/security-log.php:790` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/security-log/security-log.php
+++ b/admin/security-log/security-log.php
@@ -790 +790 @@
+		// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 		fwrite($handle, $newcontentSecLog);
```

### ⚫ FILE_UPLOAD — `admin/wizard/wizard.php:2091` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2091 +2091 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if ( move_uploaded_file($bps_tmp_file, $bps_uploaded_zip) ) {
```

### ⚫ FILE_UPLOAD — `admin/wizard/wizard.php:2148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wizard/wizard.php
+++ b/admin/wizard/wizard.php
@@ -2148 +2148 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			} else { // end if ( move_uploaded_file($bps_tmp_file, $bps_uploaded_zip) ) {
```

### ⚫ LFI — `403.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/403.php
+++ b/403.php
@@ -99 +99 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input', false, NULL, 0, 5 );
```

### ⚫ LFI — `403.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/403.php
+++ b/403.php
@@ -104 +104 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input', false, NULL, 0, 500 );
```

### ⚫ LFI — `403.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/403.php
+++ b/403.php
@@ -106 +106 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input', false, NULL, 0, 250000 ); // roughly 250KB Max Limit
```

### ⚫ LFI — `404.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/404.php
+++ b/404.php
@@ -82 +82 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input', false, NULL, 0, 5 );
```

### ⚫ LFI — `404.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/404.php
+++ b/404.php
@@ -87 +87 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input', false, NULL, 0, 500 );
```

### ⚫ LFI — `404.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/404.php
+++ b/404.php
@@ -89 +89 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input', false, NULL, 0, 250000 ); // roughly 250KB Max Limit
```

### ⚫ LFI — `405.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/405.php
+++ b/405.php
@@ -96 +96 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input', false, NULL, 0, 5 );
```

### ⚫ LFI — `405.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/405.php
+++ b/405.php
@@ -101 +101 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input', false, NULL, 0, 500 );
```

### ⚫ LFI — `405.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/405.php
+++ b/405.php
@@ -103 +103 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input', false, NULL, 0, 250000 ); // roughly 250KB Max Limit
```

### ⚫ XSS — `admin/db-backup-security/db-backup-security.php:1060` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1060 +1060 @@
+	// FIX: esc_html( $DBBDescription )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="text" name="DBBDescription" class="dbb-text-500" value="'.esc_html($DBBDescription).'" /><br>';
```

### ⚫ XSS — `admin/db-backup-security/db-backup-security.php:1064` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1064 +1064 @@
-	echo '<input type="text" name="DBBFolder" class="dbb-text-500" value="'; echo esc_html(trim(stripslashes($DBBFolder))); echo '" /><br>';	
+	// FIX: esc_html( $DBBFolder )   /* or esc_attr / wp_kses_post depending on context */
+	echo '<input type="text" name="DBBFolder" class="dbb-text-500" value="'; echo esc_html(trim(stripslashes($DBBFolder))); echo '" /><br>';
```

### ⚫ XSS — `admin/db-backup-security/db-backup-security.php:1068` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1068 +1068 @@
+	// FIX: esc_html( $DBBDownloadLink )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="text" name="DBBDownloadLink" class="dbb-text-500" value="'; echo esc_url(trim($DBBDownloadLink)); echo '" /><br>';
```

### ⚫ XSS — `admin/db-backup-security/db-backup-security.php:1212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1212 +1212 @@
+	// FIX: esc_html( $DBBFolderReset )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="text" name="DBBFolderReset" class="regular-text-short-fixed" style="width:325px;margin:0px 0px 10px 0px;" value="'; echo esc_html(trim(stripslashes($DBBFolderReset))); echo '" /><br>';
```

### ⚫ XSS — `admin/db-backup-security/db-backup-security.php:1596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/db-backup-security/db-backup-security.php
+++ b/admin/db-backup-security/db-backup-security.php
@@ -1596 +1596 @@
+    // FIX: esc_html( $DBTablePrefix )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" name="DBTablePrefix" value="<?php echo esc_html($DBTablePrefix); ?>" class="table-prefix-changer" style="width:152px" /> <br />
```

### ⚫ XSS — `admin/login/login.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -529 +529 @@
+    // FIX: esc_html( $login_security_search )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" name="LSSearch" class="LSSearch-text" style="width:170px" value="<?php echo esc_html($login_security_search); ?>" />
```

### ⚫ XSS — `admin/login/login.php:1039` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1039 +1039 @@
+    // FIX: esc_html( $bps_tooltip_captcha_title_hidden )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="bps_tooltip_captcha_title_hidden" id="colorPickerHidden" value="<?php echo esc_html( $bps_tooltip_captcha_title_hidden ); ?>">
```

### ⚫ XSS — `admin/login/login.php:1040` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1040 +1040 @@
+    // FIX: esc_html( $bps_tooltip_captcha_title_bold )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_tooltip_captcha_title_bold" style="margin:0px 0px 10px 8px;" value="1" <?php echo esc_html($bps_tooltip_captcha_title_bold); ?> /><label style="vertical-align:super;margin-left:4px;"><?php _e(' Bold', 'bulletproof-security'); ?></label>
```

### ⚫ XSS — `admin/login/login.php:1049` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1049 +1049 @@
+    // FIX: esc_html( $bps_tooltip_captcha_title_after_hidden )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="bps_tooltip_captcha_title_after_hidden" id="colorPickerHidden2" value="<?php echo esc_html( $bps_tooltip_captcha_title_after_hidden ); ?>">
```

### ⚫ XSS — `admin/login/login.php:1050` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1050 +1050 @@
+    // FIX: esc_html( $bps_tooltip_captcha_title_after_bold )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_tooltip_captcha_title_after_bold" style="margin:0px 0px 10px 8px;" value="1" <?php echo esc_html($bps_tooltip_captcha_title_after_bold); ?> /><label style="vertical-align: super;margin-left:4px;"><?php _e(' Bold', 'bulletproof-security'); ?></label>
```

### ⚫ XSS — `admin/login/login.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1095 +1095 @@
+    // FIX: esc_html( $bps_jtc_login_form )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_jtc_login_form" value="1" <?php echo esc_html($bps_jtc_login_form); ?> /><label><?php _e(' Login Form', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1145 +1145 @@
+    // FIX: esc_html( $bps_jtc_custom_form_error )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" id="crypt29" name="bps_jtc_custom_form_error" class="regular-text-short-fixed" style="width:75%;" value="<?php echo esc_html($bps_jtc_custom_form_error); ?>" /><br /><br />
```

### ⚫ XSS — `admin/login/login.php:1148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1148 +1148 @@
+    // FIX: esc_html( $bps_jtc_comment_form_error )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" id="crypt30" name="bps_jtc_comment_form_error" class="regular-text-short-fixed" style="width:75%;" value="<?php echo esc_html($bps_jtc_comment_form_error); ?>" /><br /><br />
```

### ⚫ XSS — `admin/login/login.php:1152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1152 +1152 @@
+    // FIX: esc_html( $bps_jtc_comment_form_label )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" id="crypt31" name="bps_jtc_comment_form_label" class="regular-text-short-fixed" style="width:75%;" value="<?php echo esc_html($bps_jtc_comment_form_label); ?>" /><br />
```

### ⚫ XSS — `admin/login/login.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1154 +1154 @@
+    // FIX: esc_html( $bps_jtc_comment_form_input )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" id="crypt32" name="bps_jtc_comment_form_input" class="regular-text-short-fixed" style="width:75%;" value="<?php echo esc_html($bps_jtc_comment_form_input); ?>" /><br /><br />
```

### ⚫ XSS — `admin/login/login.php:1600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1600 +1600 @@
+   // FIX: esc_html( $bps_isl_administrator )   /* or esc_attr / wp_kses_post depending on context */
    <input type="checkbox" name="bps_isl_administrator" value="1" <?php echo esc_html($bps_isl_administrator); ?> /><label><?php _e(' Administrator', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1601 +1601 @@
+    // FIX: esc_html( $bps_isl_editor )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_isl_editor" value="1" <?php echo esc_html($bps_isl_editor); ?> /><label><?php _e(' Editor', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1602 +1602 @@
-	<input type="checkbox" name="bps_isl_author" value="1" <?php echo esc_html($bps_isl_author); ?> /><label><?php _e(' Author', 'bulletproof-security'); ?></label><br />    
+	// FIX: esc_html( $bps_isl_author )   /* or esc_attr / wp_kses_post depending on context */
+	<input type="checkbox" name="bps_isl_author" value="1" <?php echo esc_html($bps_isl_author); ?> /><label><?php _e(' Author', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1603 +1603 @@
+	// FIX: esc_html( $bps_isl_contributor )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="checkbox" name="bps_isl_contributor" value="1" <?php echo esc_html($bps_isl_contributor); ?> /><label><?php _e(' Contributor', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1604 +1604 @@
+	// FIX: esc_html( $bps_isl_subscriber )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="checkbox" name="bps_isl_subscriber" value="1" <?php echo esc_html($bps_isl_subscriber); ?> /><label><?php _e(' Subscriber', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1628 +1628 @@
+    // FIX: esc_html( $bps_isl_tinymce )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_isl_tinymce" value="1" <?php  echo esc_html($bps_isl_tinymce); ?> /><label><?php _e(' Enable|Disable ISL For TinyMCE Editor', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/login/login.php:1856` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1856 +1856 @@
+    // FIX: esc_html( $bps_ace_rememberme_disable )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_ace_rememberme_disable" value="1" <?php echo esc_html($bps_ace_rememberme_disable); ?> /><label><?php _e(' Disable & do not display the Remember Me checkbox', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1873` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1873 +1873 @@
+    // FIX: esc_html( $bps_ace_administrator )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_ace_administrator" value="1" <?php echo esc_html($bps_ace_administrator); ?> /><label><?php _e(' Administrator', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1874` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1874 +1874 @@
+    // FIX: esc_html( $bps_ace_editor )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_ace_editor" value="1" <?php echo esc_html($bps_ace_editor); ?> /><label><?php _e(' Editor', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1875` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1875 +1875 @@
-	<input type="checkbox" name="bps_ace_author" value="1" <?php echo esc_html($bps_ace_author); ?> /><label><?php _e(' Author', 'bulletproof-security'); ?></label><br />    
+	// FIX: esc_html( $bps_ace_author )   /* or esc_attr / wp_kses_post depending on context */
+	<input type="checkbox" name="bps_ace_author" value="1" <?php echo esc_html($bps_ace_author); ?> /><label><?php _e(' Author', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1876` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1876 +1876 @@
+	// FIX: esc_html( $bps_ace_contributor )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="checkbox" name="bps_ace_contributor" value="1" <?php echo esc_html($bps_ace_contributor); ?> /><label><?php _e(' Contributor', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:1877` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -1877 +1877 @@
+	// FIX: esc_html( $bps_ace_subscriber )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="checkbox" name="bps_ace_subscriber" value="1" <?php echo esc_html($bps_ace_subscriber); ?> /><label><?php _e(' Subscriber', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:2019` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -2019 +2019 @@
+    // FIX: esc_html( $bps_fsp_lower_case )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="bps_fsp_lower_case" value="1" <?php echo esc_html($bps_fsp_lower_case); ?> /><label><?php _e(' At least 1 lowercase letter', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:2020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -2020 +2020 @@
+     // FIX: esc_html( $bps_fsp_upper_case )   /* or esc_attr / wp_kses_post depending on context */
      <input type="checkbox" name="bps_fsp_upper_case" value="1" <?php echo esc_html($bps_fsp_upper_case); ?> /><label><?php _e(' At least 1 uppercase letter', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:2021` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -2021 +2021 @@
-	<input type="checkbox" name="bps_fsp_number" value="1" <?php echo esc_html($bps_fsp_number); ?> /><label><?php _e(' At least 1 number', 'bulletproof-security'); ?></label><br />    
+	// FIX: esc_html( $bps_fsp_number )   /* or esc_attr / wp_kses_post depending on context */
+	<input type="checkbox" name="bps_fsp_number" value="1" <?php echo esc_html($bps_fsp_number); ?> /><label><?php _e(' At least 1 number', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/login/login.php:2022` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/login/login.php
+++ b/admin/login/login.php
@@ -2022 +2022 @@
+	// FIX: esc_html( $bps_fsp_special_char )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="checkbox" name="bps_fsp_special_char" value="1" <?php echo esc_html($bps_fsp_special_char); ?> /><label><?php _e(' At least 1 special character', 'bulletproof-security'); ?></label><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -645 +645 @@
-	<input type="checkbox" name="mmode_frontend" value="1" <?php echo esc_html($bps_maint_frontend); ?> /><label for="mmode"><?php _e('Enable FrontEnd Maintenance Mode', 'bulletproof-security'); ?></label><br /><br />    
+	// FIX: esc_html( $bps_maint_frontend )   /* or esc_attr / wp_kses_post depending on context */
+	<input type="checkbox" name="mmode_frontend" value="1" <?php echo esc_html($bps_maint_frontend); ?> /><label for="mmode"><?php _e('Enable FrontEnd Maintenance Mode', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -652 +652 @@
-    <input type="checkbox" name="mmode_backend" value="1" <?php echo esc_html($bps_maint_backend); ?> /><label for="mmode"><?php _e('Enable BackEnd Maintenance Mode ', 'bulletproof-security'); ?></label><br /><br />        
+    // FIX: esc_html( $bps_maint_backend )   /* or esc_attr / wp_kses_post depending on context */
+    <input type="checkbox" name="mmode_backend" value="1" <?php echo esc_html($bps_maint_backend); ?> /><label for="mmode"><?php _e('Enable BackEnd Maintenance Mode ', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -721 +721 @@
+    // FIX: esc_html( $bps_maint_show_visitor_ip )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="mmode_visitor_ip" value="1" <?php echo esc_html($bps_maint_show_visitor_ip); ?> /><label for="mmode"><?php _e('Display Visitor IP Address', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:723` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -723 +723 @@
+    // FIX: esc_html( $bps_maint_show_login_link )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="mmode_login_link" value="1" <?php echo esc_html($bps_maint_show_login_link); ?> /><label for="mmode"><?php _e('Display Admin|Login Link', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:725` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -725 +725 @@
+    // FIX: esc_html( $bps_maint_dashboard_reminder )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="mmode_dashboard_reminder" value="1" <?php echo esc_html($bps_maint_dashboard_reminder); ?> /><label for="mmode"><?php _e('Display Dashboard Reminder Message', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:727` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -727 +727 @@
+    // FIX: esc_html( $bps_maint_log_visitors )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="mmode_log_visitors" value="1" <?php echo esc_html($bps_maint_log_visitors); ?> /><label for="mmode"><?php _e('Enable Visitor Logging', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:729` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -729 +729 @@
+	// FIX: esc_html( $bps_maint_countdown_email )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="checkbox" name="mmode_countdown_email" value="1" <?php echo esc_html($bps_maint_countdown_email); ?> /><label for="mmode"><?php _e('Send Email when Countdown Timer has completed', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:750` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -750 +750 @@
+    // FIX: esc_html( $bps_maint_mu_entire_site )   /* or esc_attr / wp_kses_post depending on context */
     <input type="checkbox" name="mmode_mu_entire_site" value="1" <?php echo esc_html($bps_maint_mu_entire_site); ?> /><label for="mmode"><?php _e('Put The Primary Site And All Subsites In Maintenance Mode', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/maintenance/maintenance.php:752` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/maintenance/maintenance.php
+++ b/admin/maintenance/maintenance.php
@@ -752 +752 @@
-    <input type="checkbox" name="mmode_mu_subsites_only" value="1" <?php echo esc_html($bps_maint_mu_subsites_only); ?> /><label for="mmode"><?php _e('Put All Subsites In Maintenance Mode, But Not The Primary Site', 'bulletproof-security'); ?></label><br /><br />   
+    // FIX: esc_html( $bps_maint_mu_subsites_only )   /* or esc_attr / wp_kses_post depending on context */
+    <input type="checkbox" name="mmode_mu_subsites_only" value="1" <?php echo esc_html($bps_maint_mu_subsites_only); ?> /><label for="mmode"><?php _e('Put All Subsites In Maintenance Mode, But Not The Primary Site', 'bulletproof-security'); ?></label><br /><br />
```

### ⚫ XSS — `admin/system-info/system-info.php:718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/system-info/system-info.php
+++ b/admin/system-info/system-info.php
@@ -718 +718 @@
+	// FIX: esc_html( $_SERVER['HTTP_ACCEPT_ENCODING'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<strong><span class="sysinfo-label-text">'.__('Browser Compression Supported', 'bulletproof-security').':</span></strong> '.esc_html($_SERVER['HTTP_ACCEPT_ENCODING']);
```

### ⚫ XSS — `admin/system-info/system-info.php:1246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/system-info/system-info.php
+++ b/admin/system-info/system-info.php
@@ -1246 +1246 @@
+    // FIX: esc_html( $bpsURLGET )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" name="bpsURLGET" class="form-300" value="<?php echo esc_url($bpsURLGET); ?>" /> <br />
```

### ⚫ XSS — `includes/login-security.php:1105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/login-security.php
+++ b/includes/login-security.php
@@ -1105 +1105 @@
+    // FIX: esc_html( $bps_tooltip_captcha_hover_text )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" name="reference" id="reference" class="input" title="<?php echo esc_attr($bps_tooltip_captcha_hover_text); ?>" value="<?php echo esc_attr(stripslashes($reference)); ?>" />
```

### ⚫ XSS — `includes/login-security.php:1106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/login-security.php
+++ b/includes/login-security.php
@@ -1106 +1106 @@
+    // FIX: esc_html( $captcha )   /* or esc_attr / wp_kses_post depending on context */
     <input type="text" name="captcha" id="captcha" class="input" value="<?php echo esc_attr(stripslashes($captcha)); ?>" style="display:none;" />
```

---

```
======================================
Round Summary

Target:          bulletproof-security
Version:         7.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      64  FalsePositives(x-verified): 68
Root Cause:      $response 	= wp_remote_get( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
