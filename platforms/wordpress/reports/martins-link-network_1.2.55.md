# Vulnerability Scan Report — `martins-link-network` v1.2.55

- Generated: 2026-09-18 00:28:18Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c3c304533fb55f1f91e22c5f9fe554016fd62028d4a35299c1cf63ecb2a13aea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `martinsLinkNetwork.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/martinsLinkNetwork.php
+++ b/martinsLinkNetwork.php
@@ -188 +188 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option("martinslinknetwork_key", $key, false);
```

### ⚪ OPTIONS_WRITE — `martinsLinkNetwork.php:1249` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/martinsLinkNetwork.php
+++ b/martinsLinkNetwork.php
@@ -1249 +1249 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option("martinslinknetwork_key", $key, false);
```

## Cross-verified false positives

### ⚫ XSS — `martinsLinkNetwork.php:1119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/martinsLinkNetwork.php
+++ b/martinsLinkNetwork.php
@@ -1119 +1119 @@
-                            <a href="<?php echo esc_url(admin_url("/plugins.php?action=deactivate&plugin=martins-link-network%2FmartinsLinkNetwork.php&plugin_status=all&paged=1&s&_wpnonce=" . $_GET["_wpnonce"] . "&skip_martins-link-network-deactivation=1")); ?>" 
+                            // FIX: esc_html( $_GET["_wpnonce"] )   /* or esc_attr / wp_kses_post depending on context */
+                            <a href="<?php echo esc_url(admin_url("/plugins.php?action=deactivate&plugin=martins-link-network%2FmartinsLinkNetwork.php&plugin_status=all&paged=1&s&_wpnonce=" . $_GET["_wpnonce"] . "&skip_martins-link-network-deactivation=1")); ?>"
```

---

```
======================================
Round Summary

Target:          martins-link-network
Version:         1.2.55
Finding:         options_write via update_option
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_option("martinslinknetwork_key", $key, false);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
