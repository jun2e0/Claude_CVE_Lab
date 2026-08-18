# Vulnerability Scan Report — `gsheetconnector-forminator` v1.0.18

- Generated: 2026-08-18 05:25:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d098998c0c1b447bf47d68db3ca39fb9068d5d8eeab55df3de2496726fd40cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 6 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/pages/gs-formntr-integration.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pages/gs-formntr-integration.php
+++ b/includes/pages/gs-formntr-integration.php
@@ -35 +35 @@
+    // FIX: esc_html( $_GET['code'] )   /* or esc_attr / wp_kses_post depending on context */
     value="<?php echo (isset($_GET['code']) && $_GET['code'] != "") ? '1' : '0'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-formntr-adds.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:formntr_gs_set_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax formntr_gs_set_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-formntr-adds.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:formntr_gs_close_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax formntr_gs_close_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-formntr-processes.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_gs_formntr_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_gs_formntr_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-formntr-processes.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_gs_formntr_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_gs_formntr_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-formntr-processes.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gs_formntr_clear_logs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gs_formntr_clear_logs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gs-formntr-processes.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sync_formntr_google_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sync_formntr_google_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/class-gs-formntr-services.php:622` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $feed_data reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-gs-formntr-processes.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=gs_formntr_access_code, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/pages/gs-formntr-integration.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/gs-formntr-integration.php
+++ b/includes/pages/gs-formntr-integration.php
@@ -111 +111 @@
+                            // FIX: esc_html( $_GET['code'] )   /* or esc_attr / wp_kses_post depending on context */
                             value="<?php echo esc_attr(isset($_GET['code']) ? sanitize_text_field(wp_unslash($_GET['code'])) : ''); ?>"
```

---

```
======================================
Round Summary

Target:          gsheetconnector-forminator
Version:         1.0.18
Finding:         xss via echo
Status:          needs_review
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      value="<?php echo (isset($_GET['code']) && $_GET['code'] != "") ? '1' : '0'; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
