# Vulnerability Scan Report — `all-404-redirect-to-homepage` v5.6

- Generated: 2026-07-29 08:18:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d846ae1afbddb8801f4a073036244be213c8b8a8cbe35878588ea9b3561f6edb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `all-404-redirect-to-homepage.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:P404REDIRECT_HideAlert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax P404REDIRECT_HideAlert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `option_page.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/option_page.php
+++ b/option_page.php
@@ -599 +599 @@
+                        // FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="orderby" value="<?php echo esc_attr($_GET['orderby']); ?>" />
```

### ⚫ XSS — `option_page.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/option_page.php
+++ b/option_page.php
@@ -602 +602 @@
+                        // FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="order" value="<?php echo esc_attr($_GET['order']); ?>" />
```

---

```
======================================
Round Summary

Target:          all-404-redirect-to-homepage
Version:         5.6
Finding:         broken_access_control via authed-ajax:P404REDIRECT_HideAlert
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_P404REDIRECT_HideAlert -> P404REDIRECT_HideAlert()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
