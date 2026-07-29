# Vulnerability Scan Report — `hash-form` v1.4.0

- Generated: 2026-07-29 00:06:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6594579b6d54285ea1e64f02b2ef3281f3df1e4ccbf9646f2cc1c08145a58c35`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `admin/classes/HashFormHelper.php:51` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/classes/HashFormHelper.php
+++ b/admin/classes/HashFormHelper.php
@@ -51 +51 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = call_user_func($sanitize, ($value ? htmlspecialchars_decode($value) : ''));
```

### ⚪ DESERIALIZE — `admin/classes/HashFormHelper.php:900` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/classes/HashFormHelper.php
+++ b/admin/classes/HashFormHelper.php
@@ -900 +900 @@
+        // FIX: json_decode($entry_value) OR unserialize($entry_value, ['allowed_classes' => false])
         $entry_value = maybe_unserialize($value['value']);
```

### ⚪ DESERIALIZE — `admin/classes/HashFormHelper.php:901` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/classes/HashFormHelper.php
+++ b/admin/classes/HashFormHelper.php
@@ -901 +901 @@
+        // FIX: json_decode($entry_type) OR unserialize($entry_type, ['allowed_classes' => false])
         $entry_type = maybe_unserialize($value['type']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/HashFormEntry.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:hashform_process_entry`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process_entry() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/HashFormEntry.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hashform_process_entry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax process_entry() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `admin/classes/HashFormUploader.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/classes/HashFormUploader.php
+++ b/admin/classes/HashFormUploader.php
@@ -28 +28 @@
+        // FIX: use an allowlist; validate_file($raw_input_data) and restrict to a known base dir
         $raw_input_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          hash-form
Version:         1.4.0
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $value = call_user_func($sanitize, ($value ? htmlspecialchars_decode($value) : '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
