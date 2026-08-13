# Vulnerability Scan Report — `moloni` v5.0.07

- Generated: 2026-08-13 22:25:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6641774472950a08defe31bf439d0e79fac52ca289c6f367c49c7af24c1cc0c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `src/Hooks/Ajax.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler genInvoice is [NO-GUARD | HIGH] with guard=wp_ajax_genInvoice and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Hooks/Ajax.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler discardOrder is [NO-GUARD | HIGH] with guard=wp_ajax_discardOrder and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Hooks/Ajax.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler toolsCreateWcProduct is [NO-GUARD | HIGH] with guard=wp_ajax_toolsCreateWcProduct and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Hooks/Ajax.php:167` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler toolsUpdateWcStock is [NO-GUARD | HIGH] with guard=wp_ajax_toolsUpdateWcStock and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Hooks/Ajax.php:232` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler toolsCreateMoloniProduct is [NO-GUARD | HIGH] with guard=wp_ajax_toolsCreateMoloniProduct and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Hooks/Ajax.php:285` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler toolsUpdateMoloniStock is [NO-GUARD | HIGH] with guard=wp_ajax_toolsUpdateMoloniStock and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Templates/Containers/Logs.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Templates/Containers/Logs.php
+++ b/src/Templates/Containers/Logs.php
@@ -39 +39 @@
+                        // FIX: esc_html( $_GET['filter_date'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?= esc_html($_GET['filter_date'] ?? $_POST['filter_date'] ?? '') ?>"
```

### ⚫ XSS — `src/Templates/Containers/Logs.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Templates/Containers/Logs.php
+++ b/src/Templates/Containers/Logs.php
@@ -67 +67 @@
+                        // FIX: esc_html( $_GET['filter_message'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?= esc_html($_GET['filter_message'] ?? $_POST['filter_message'] ?? '') ?>"
```

### ⚫ XSS — `src/Templates/Containers/Logs.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Templates/Containers/Logs.php
+++ b/src/Templates/Containers/Logs.php
@@ -75 +75 @@
+                        // FIX: esc_html( $_GET['filter_context'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?= esc_html($_GET['filter_context'] ?? $_POST['filter_context'] ?? '') ?>"
```

---

```
======================================
Round Summary

Target:          moloni
Version:         5.0.07
Finding:         broken_access_control via SQL write (non-$wpdb handle)
Status:          axis_review
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      "INSERT INTO `" . $wpdb->get_blog_prefix() . "moloni_logs`(log_level, company_id
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
