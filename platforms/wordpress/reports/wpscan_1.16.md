# Vulnerability Scan Report — `wpscan` v1.16

- Generated: 2026-07-23 12:13:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f41912a0569d79bd858fcb28be64778d2f559a7ab55b42df0dbbc3756bf3452`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 RCE — `app/Checks/System.php:300` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Checks/System.php
+++ b/app/Checks/System.php
@@ -300 +300 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 					$res = call_user_func( array( $this->checks[ $check ]['instance'], $action['method'] ) );
```

### ⚪ RCE — `app/Checks/System.php:335` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Checks/System.php
+++ b/app/Checks/System.php
@@ -335 +335 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 					call_user_func( array( $this->checks[ $check ]['instance'], $action['method'] ) );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('action-scheduler'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php
+++ b/libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php
@@ -408 +408 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ OPEN_REDIRECT — `libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php:649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('action-scheduler'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php
+++ b/libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php
@@ -649 +649 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ XSS — `libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php
+++ b/libraries/action-scheduler/classes/abstracts/ActionScheduler_Abstract_ListTable.php
@@ -459 +459 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="' . esc_attr( $value ) . '" ' . esc_html( $value == $default ? 'selected' : '' )  .'>'
```

---

```
======================================
Round Summary

Target:          wpscan
Version:         1.16
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      $res = call_user_func( array( $this->checks[ $check ]['instance'], $action['meth
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
