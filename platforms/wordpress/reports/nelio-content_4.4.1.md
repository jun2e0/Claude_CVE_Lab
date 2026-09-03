# Vulnerability Scan Report — `nelio-content` v4.4.1

- Generated: 2026-09-03 22:53:51Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `149c071c2d4dede2851abfe67b18323105c0b52577122468c45fe465d6d85efd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 3 |
| ⚪ needs_review | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/post-types/reusable-messages/class-nelio-content-reusable-message-rest-controller.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches assert with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches assert

**Suggested fix (diff):**

```diff
--- a/includes/post-types/reusable-messages/class-nelio-content-reusable-message-rest-controller.php
+++ b/includes/post-types/reusable-messages/class-nelio-content-reusable-message-rest-controller.php
@@ -142 +142 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 		assert( $message instanceof Nelio_Content_Reusable_Message );
```

### 🟠 OPTIONS_WRITE — `includes/rest/class-nelio-content-statuses-rest-controller.php:176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-nelio-content-statuses-rest-controller.php
+++ b/includes/rest/class-nelio-content-statuses-rest-controller.php
@@ -176 +176 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'nc_statuses', $statuses );
```

### ⚪ RCE — `includes/post-types/reusable-messages/class-nelio-content-reusable-message-rest-controller.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/post-types/reusable-messages/class-nelio-content-reusable-message-rest-controller.php
+++ b/includes/post-types/reusable-messages/class-nelio-content-reusable-message-rest-controller.php
@@ -129 +129 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 		assert( ! is_wp_error( $message ), 'Message has been validated and is therefore parseable' );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/helpers/class-nelio-content-analytics-helper.php:732` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/rest/class-nelio-content-feed-rest-controller.php:344` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=nc_feeds, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-nelio-content-external-featured-image-public.php:378` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=nc_efi_placeholder_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          nelio-content
Version:         4.4.1
Finding:         rce via assert
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      assert( $message instanceof Nelio_Content_Reusable_Message );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
