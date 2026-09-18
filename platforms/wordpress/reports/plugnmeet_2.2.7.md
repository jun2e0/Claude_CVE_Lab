# Vulnerability Scan Report — `plugnmeet` v2.2.7

- Generated: 2026-09-18 02:14:01Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `feb7973a1f7facca4db5853220622f2b014728debbd2088b819952bb3f5fc153`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 RCE — `helpers/ajaxHelper.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/helpers/ajaxHelper.php
+++ b/helpers/ajaxHelper.php
@@ -45 +45 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 			return call_user_func( $sanitizer, $value );
```

### ⚪ XSS — `admin/partials/plugnmeet-admin-edit-room.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/plugnmeet-admin-edit-room.php
+++ b/admin/partials/plugnmeet-admin-edit-room.php
@@ -21 +21 @@
+        // FIX: esc_html( $_GET['task'] )   /* or esc_attr / wp_kses_post depending on context */
         <h1 class="wp-heading-inline"><?php echo $_GET['task'] === "add" ? "Add room" : "Edit room" ?></h1>
```

### ⚪ RCE — `helpers/ajaxHelper.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/helpers/ajaxHelper.php
+++ b/helpers/ajaxHelper.php
@@ -70 +70 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitized_array[] ) + allowlist
                 $sanitized_array[] = call_user_func( $sanitizer, $value );
```

### 🔶 RCE — `admin/class-plugnmeet-admin.php:308` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in sanitize_value - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `admin/class-plugnmeet-room-page.php:177` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in populate_meeting_summary_context, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          plugnmeet
Version:         2.2.7
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      return call_user_func( $sanitizer, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
