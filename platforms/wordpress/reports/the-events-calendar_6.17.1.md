# Vulnerability Scan Report — `the-events-calendar` v6.17.1

- Generated: 2026-07-23 00:35:36Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `e990eadc4d944fea23f492e75c4d4df8407c8bfedcf59cd79a070da1819d237a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `src/Tribe/Aggregator/Tabs/New.php:715` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Aggregator/Tabs/New.php
+++ b/src/Tribe/Aggregator/Tabs/New.php
@@ -715 +715 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $url_map[ $type ], home_url() ) )
 		wp_redirect( $url_map[ $type ] );
```

### 🟠 SQLI — `src/Tribe/Meta/Save.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Meta/Save.php
+++ b/src/Tribe/Meta/Save.php
@@ -94 +94 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( "DELETE FROM $wpdb->postmeta WHERE `meta_key` = '$meta_key' AND `meta_value` = $preview_post_id" );
```

### 🟢 OPEN_REDIRECT — `src/Tribe/Aggregator/Tabs/Scheduled.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Aggregator/Tabs/Scheduled.php
+++ b/src/Tribe/Aggregator/Tabs/Scheduled.php
@@ -173 +173 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $sendback, home_url() ) )
 wp_redirect( $sendback );
```

### 🔵 XSS — `src/Tribe/Main.php:3340` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Main.php
+++ b/src/Tribe/Main.php
@@ -3340 +3340 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->verify_unique_name( $_REQUEST['name'], $_REQUEST['type'] );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/Tribe/Ignored_Events.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Tribe/Ignored_Events.php
+++ b/src/Tribe/Ignored_Events.php
@@ -260 +260 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $sendback, home_url() ) )
 			wp_redirect( $sendback );
```

### ⚫ XSS — `common/src/views/promoter/auth.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/src/views/promoter/auth.php
+++ b/common/src/views/promoter/auth.php
@@ -41 +41 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( wp_login_url( $_SERVER['REQUEST_URI'] ) ); ?>">
```

### ⚫ XSS — `common/src/views/promoter/auth.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/src/views/promoter/auth.php
+++ b/common/src/views/promoter/auth.php
@@ -48 +48 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( wp_logout_url( $_SERVER['REQUEST_URI'] ) ); ?>">
```

---

```
======================================
Round Summary

Target:          the-events-calendar
Version:         6.17.1
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      wp_redirect( $url_map[ $type ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
