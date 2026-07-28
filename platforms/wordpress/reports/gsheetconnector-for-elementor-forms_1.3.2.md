# Vulnerability Scan Report — `gsheetconnector-for-elementor-forms` v1.3.2

- Generated: 2026-07-28 01:48:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d0304f1e79c5d0189fb656e2eaa29e6a9d23418e54db30a1ee4f162179612257`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/pages/gsc-feed-google-sheet.php:256` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/pages/gsc-feed-google-sheet.php
+++ b/includes/pages/gsc-feed-google-sheet.php
@@ -256 +256 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize($value->meta_value);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gsc-elementor-integration.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_gscelementor_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_gscelementor_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gsc-elementor-integration.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_gscelementor_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_gscelementor_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gsc-elementor-integration.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:get_google_tab_list_by_sheetname`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_google_tab_list_by_sheetname() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gsc-elementor-integration.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_auth_gscelementor`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_auth_gscelementor() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gsc-elementor-integration.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gselef_free_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gselef_free_dismiss_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gsc-elementor-integration.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gselef_free_snooze_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gselef_free_snooze_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/pages/gsc-integration.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/gsc-integration.php
+++ b/includes/pages/gsc-integration.php
@@ -67 +67 @@
+                // FIX: esc_html( $get_code )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="get_code" id="get_code" value="<?php echo esc_attr($get_code); ?>">
```

---

```
======================================
Round Summary

Target:          gsheetconnector-for-elementor-forms
Version:         1.3.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $meta_value = maybe_unserialize($value->meta_value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
