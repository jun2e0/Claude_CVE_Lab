# Vulnerability Scan Report — `travelers-map` v2.3.5

- Generated: 2026-09-30 10:40:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca6f833c07e2d6151f2abbb292c2fc17eaaaa6d95cee5ffab62d5f14b3a3350f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/admin/cttm-admin.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/cttm-admin.php
+++ b/includes/admin/cttm-admin.php
@@ -245 +245 @@
+                                                                                                                                                    // FIX: esc_html( $latitude )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                                                                     echo $latitude;
```

### ⚪ XSS — `includes/admin/cttm-admin.php:257` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/cttm-admin.php
+++ b/includes/admin/cttm-admin.php
@@ -257 +257 @@
+                                                                                                                                    // FIX: esc_html( $longitude )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                                                     echo $longitude;
```

### 🟣 BROKEN_ACCESS_CONTROL — `travelers-map.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_cttm_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax cttm_ajax_notice_handler() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/cttm-admin.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/cttm-admin.php
+++ b/includes/admin/cttm-admin.php
@@ -285 +285 @@
+                                                                                                                                                // FIX: esc_html( $customexcerpt )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                                                                 echo esc_html($customexcerpt);
```

---

```
======================================
Round Summary

Target:          travelers-map
Version:         2.3.5
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo $latitude;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
