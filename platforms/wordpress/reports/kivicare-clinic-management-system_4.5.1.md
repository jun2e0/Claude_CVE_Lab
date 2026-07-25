# Vulnerability Scan Report — `kivicare-clinic-management-system` v4.5.1

- Generated: 2026-07-25 02:58:59Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9fc178774cb1c56a86c559c0f92ab89f7bde1569841e7dc491ecf1ca6b9f4f1e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ SQLI — `app/controllers/api/SettingsController/CommonSettings.php:58` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/controllers/api/SettingsController/CommonSettings.php
+++ b/app/controllers/api/SettingsController/CommonSettings.php
@@ -58 +58 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
                 $results = $this->db->get_var("SELECT fields FROM {$customFieldTable} WHERE id={$request_data['id']}");
```

### ⚪ PATH_TRAVERSAL — `app/controllers/api/frontend/KCBookAppoinmentShortcode.php:492` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/controllers/api/frontend/KCBookAppoinmentShortcode.php
+++ b/app/controllers/api/frontend/KCBookAppoinmentShortcode.php
@@ -492 +492 @@
+        // FIX: sanitize_file_name( basename( $tmp_file ) ) + base-dir containment check
         if (file_put_contents($tmp_file, $file_content) === false) {
```

## Cross-verified false positives

### ⚫ LFI — `app/controllers/api/frontend/KCBookAppoinmentShortcode.php:426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/controllers/api/frontend/KCBookAppoinmentShortcode.php
+++ b/app/controllers/api/frontend/KCBookAppoinmentShortcode.php
@@ -426 +426 @@
+        // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
         $file_content = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          kivicare-clinic-management-system
Version:         4.5.1
Finding:         sqli via wpdb->get_var
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $results = $this->db->get_var("SELECT fields FROM {$customFieldTable} WHERE id={
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
