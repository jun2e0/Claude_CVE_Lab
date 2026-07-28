# Vulnerability Scan Report — `getpaid-stripe-payments` v2.3.25

- Generated: 2026-07-28 01:53:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a1d56814072ea32ffe5a4b65a09d669a67ef8ec59cbf1843f0511ffbbb71a380`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/class-getpaid-stripe-ipn-handler.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-getpaid-stripe-ipn-handler.php
+++ b/includes/class-getpaid-stripe-ipn-handler.php
@@ -76 +76 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( array( $this, 'process_' . $event_type ), $event->data->object, $event );
```

### ⚪ OPEN_REDIRECT — `includes/class-getpaid-stripe-gateway.php:317` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-getpaid-stripe-gateway.php
+++ b/includes/class-getpaid-stripe-gateway.php
@@ -317 +317 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $result, home_url() ) )
 		wp_redirect( $result ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-getpaid-stripe-ipn-handler.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-getpaid-stripe-ipn-handler.php
+++ b/includes/class-getpaid-stripe-ipn-handler.php
@@ -45 +45 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = @file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          getpaid-stripe-payments
Version:         2.3.25
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      call_user_func( array( $this, 'process_' . $event_type ), $event->data->object, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
