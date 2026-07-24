# Vulnerability Scan Report — `advanced-woo-search` v3.67

- Generated: 2026-07-24 11:08:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `132e50aa5f0fe98cae07f2f2880dcd85bc897ee975e1a76a7ab8418162213cce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-aws-admin-ajax.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aws-indexEnable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax index_enable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-aws-admin-ajax.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aws-indexDisabled`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax index_disabled() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-aws-admin-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aws-hideWelcomeNotice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_welcome_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-aws-integrations.php:2484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aws-integrations.php
+++ b/includes/class-aws-integrations.php
@@ -2484 +2484 @@
+                                // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                                 var s = encodeURIComponent( '<?php echo esc_attr( $_GET['s'] ); ?>' );
```

---

```
======================================
Round Summary

Target:          advanced-woo-search
Version:         3.67
Finding:         broken_access_control via authed-ajax:aws-indexEnable
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_aws-indexEnable -> index_enable()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
