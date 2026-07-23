# Vulnerability Scan Report — `hivepress` v1.7.26

- Generated: 2026-07-23 13:37:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9e1a00296b1cffc8fa65c0dc03d0a4184783abdc53eebd933c0ae6b0967e599c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/components/class-router.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/components/class-router.php
+++ b/includes/components/class-router.php
@@ -140 +140 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $route['match'] ) + allowlist
 if ( isset( $route['match'] ) && call_user_func( $route['match'] ) ) {
```

### 🔵 RCE — `includes/controllers/class-listing.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/controllers/class-listing.php
+++ b/includes/controllers/class-listing.php
@@ -358 +358 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 					$value = call_user_func( [ $listing, 'get_' . $field->get_name() ] );
```

### ⚪ XSS — `templates/email/email-content.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/email/email-content.php
+++ b/templates/email/email-content.php
@@ -5 +5 @@
+// FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
 echo $email->get_body();
```

---

```
======================================
Round Summary

Target:          hivepress
Version:         1.7.26
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      if ( isset( $route['match'] ) && call_user_func( $route['match'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
