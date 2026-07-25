# Vulnerability Scan Report — `nelio-content` v4.3.8

- Generated: 2026-07-25 01:46:45Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `cadd2934a29521f279234c85b04e69221a6d1974bed547d03469ee7026d503c4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |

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

---

```
======================================
Round Summary

Target:          nelio-content
Version:         4.3.8
Finding:         rce via assert
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      assert( $message instanceof Nelio_Content_Reusable_Message );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
