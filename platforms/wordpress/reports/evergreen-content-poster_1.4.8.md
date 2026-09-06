# Vulnerability Scan Report — `evergreen-content-poster` v1.4.8

- Generated: 2026-09-06 04:07:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a59ddbd25d9c660c7bbb336e98f932de4c8484d56c7bf099d69524cfc6631a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `admin/class-evergreen_content_poster-content-library.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches print_r, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-evergreen_content_poster-content-library.php
+++ b/admin/class-evergreen_content_poster-content-library.php
@@ -276 +276 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             error_log('POST data: ' . print_r($_POST, true));
```

### ⚫ SQL_INJECTION — `admin/class-evergreen_content_poster-content-library.php:978` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis sqli: $allCategories reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          evergreen-content-poster
Version:         1.4.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
