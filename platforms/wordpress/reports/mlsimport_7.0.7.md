# Vulnerability Scan Report — `mlsimport` v7.0.7

- Generated: 2026-07-26 05:47:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e137a942d83f357eefde1510d1d675f4e6b1a680edccedc3846ab26895546d27`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/class-mlsimport-admin.php:1990` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-mlsimport-admin.php
+++ b/admin/class-mlsimport-admin.php
@@ -1990 +1990 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->generateMetaOptionsHtml($postId, $foundItems, $lastDate, $mlsimportItemHowMany, $mlsimportItemStatCron, $mlsimportMlsId, $fieldImport, $hasError);
```

### 🟢 LFI — `includes/standalone/class-mlsimport-standalone-render.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/standalone/class-mlsimport-standalone-render.php
+++ b/includes/standalone/class-mlsimport-standalone-render.php
@@ -203 +203 @@
+// FIX: use an allowlist; validate_file($search_template) and restrict to a known base dir
 include $search_template; // Uses $args.
```

### 🟣 BROKEN_ACCESS_CONTROL — `mlsimport.php:154` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mlsimport_dismiss_protected_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mlsimport_handle_dismiss_protected_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mlsimport.php:852` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mlsimport_save_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mlsimport_save_account_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mlsimport.php:921` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mlsimport_save_mls_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax mlsimport_save_mls_data_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/mlsimport-onboarding.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mlsimport_test_account_connection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mlsimport_ajax_test_account_connection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/mlsimport-onboarding.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mlsimport_test_mls_connection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mlsimport_ajax_test_mls_connection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/mlsimport-onboarding.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mlsimport_run_test_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mlsimport_ajax_run_test_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/standalone/class-mlsimport-term-meta.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/standalone/class-mlsimport-term-meta.php
+++ b/includes/standalone/class-mlsimport-term-meta.php
@@ -173 +173 @@
+			// FIX: esc_html( $image_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" class="mlsimport-term-image__id" name="<?php echo esc_attr( self::IMAGE_KEY ); ?>" value="<?php echo esc_attr( (string) $image_id ); ?>">
```

---

```
======================================
Round Summary

Target:          mlsimport
Version:         7.0.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      echo $this->generateMetaOptionsHtml($postId, $foundItems, $lastDate, $mlsimportI
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
