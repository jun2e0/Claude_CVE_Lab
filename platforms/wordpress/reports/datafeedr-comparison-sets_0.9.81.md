# Vulnerability Scan Report — `datafeedr-comparison-sets` v0.9.81

- Generated: 2026-07-27 01:59:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38b40addd5f815a0ecfcd5dca727525c8383440d90a13726a9933533bc09f952`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 7 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/actions.php:1090` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1090 +1090 @@
+		// FIX: json_decode($last_query) OR unserialize($last_query, ['allowed_classes' => false])
 		$last_query = unserialize( $compset['last_query'] );
```

### 🟠 XSS — `includes/actions.php:1104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1104 +1104 @@
+// FIX: esc_html( $sform )   /* or esc_attr / wp_kses_post depending on context */
 echo $sform->render( '_dfrcs_query', $last_query );
```

### 🟠 XSS — `includes/actions.php:1112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1112 +1112 @@
+            // FIX: esc_html( $hash )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="dfrcs_hash" id="dfrcs_hash" value="<?php echo $hash; ?>"/>
```

### 🟠 XSS — `includes/actions.php:1681` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1681 +1681 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrapi_output_api_error( $data );
```

### 🟠 XSS — `includes/actions.php:1688` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1688 +1688 @@
+// FIX: esc_html( $data['params'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="dfrcs_query"><span>' . dfrapi_display_api_request( $data['params'] ) . '</span></div>';
```

### 🟢 DESERIALIZE — `includes/functions.php:853` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $hash/$products)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -853 +853 @@
+// FIX: json_decode($included) OR unserialize($included, ['allowed_classes' => false])
 $included = dfrcs_extract_all_product_ids_from_products_array( unserialize( $compset['products'] ) );
```

### 🔵 DESERIALIZE — `includes/actions.php:1389` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1389 +1389 @@
+	// FIX: json_decode($removed) OR unserialize($removed, ['allowed_classes' => false])
 	$removed = unserialize( $compset['removed'] );
```

### 🔵 DESERIALIZE — `includes/actions.php:1395` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1395 +1395 @@
+	// FIX: json_decode($added) OR unserialize($added, ['allowed_classes' => false])
 	$added = unserialize( $compset['added'] );
```

### 🔵 DESERIALIZE — `includes/actions.php:1469` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1469 +1469 @@
+	// FIX: json_decode($removed) OR unserialize($removed, ['allowed_classes' => false])
 	$removed = unserialize( $compset['removed'] );
```

### 🔵 DESERIALIZE — `includes/actions.php:1475` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1475 +1475 @@
+	// FIX: json_decode($added) OR unserialize($added, ['allowed_classes' => false])
 	$added = unserialize( $compset['added'] );
```

### 🔵 DESERIALIZE — `includes/actions.php:1549` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1549 +1549 @@
+	// FIX: json_decode($added) OR unserialize($added, ['allowed_classes' => false])
 	$added = unserialize( $compset['added'] );
```

### 🔵 DESERIALIZE — `includes/actions.php:1666` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1666 +1666 @@
+	// FIX: json_decode($removed) OR unserialize($removed, ['allowed_classes' => false])
 	$removed = ( ! empty( $compset['removed'] ) ) ? unserialize( $compset['removed'] ) : array();
```

### 🔵 XSS — `includes/actions.php:1696` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -1696 +1696 @@
+		// FIX: esc_html( $data['products'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo dfrcs_display_search_results( $data['products'], $hash );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1356` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrcs_remove_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax dfrcs_remove_product() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1436` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrcs_restore_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax dfrcs_restore_product() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1518` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrcs_add_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax dfrcs_add_product() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          datafeedr-comparison-sets
Version:         0.9.81
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 0
Root Cause:      $last_query = unserialize( $compset['last_query'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
