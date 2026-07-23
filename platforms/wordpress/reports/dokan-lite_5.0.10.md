# Vulnerability Scan Report — `dokan-lite` v5.0.10

- Generated: 2026-07-23 05:15:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf13ce35eaa187f40fd43915bb74a4f0a7f9c26ee741cdcb9bdceaeff864e2ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/Ajax.php:782` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -782 +782 @@
+        // FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
         if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `includes/Order/Ajax.php:59` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Order/Ajax.php
+++ b/includes/Order/Ajax.php
@@ -59 +59 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = (array) $term;
```

### 🔵 SQLI — `includes/Product/Hooks.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wpdb->get_results, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Product/Hooks.php
+++ b/includes/Product/Hooks.php
@@ -106 +106 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $query_results )   /* never interpolate raw */
         $query_results = apply_filters( 'dokan_store_product_search_results', $wpdb->get_results( $querystr ), $store_id, $keyword ); // phpcs:ignore
```

### ⚪ HEADER_INJECTION — `includes/REST/OrderController.php:678` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/REST/OrderController.php
+++ b/includes/REST/OrderController.php
@@ -678 +678 @@
+        // FIX: strip CR/LF and sanitize before header( $response )
         $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, str_replace( '(?P<id>[\d]+)', $order->get_id(), $this->base ), $note_id ) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dokan_login_user`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler login_user() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['dokan_reviews'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Pointers.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dokan-dismiss-wp-pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_screen() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/REST/OrderController.php:678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/REST/OrderController.php
+++ b/includes/REST/OrderController.php
@@ -678 +678 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
         $response->header( 'Location', rest_url( sprintf( '/%s/%s/%d', $this->namespace, str_replace( '(?P<id>[\d]+)', $order->get_id(), $this->base ), $note_id ) ) );
```

### ⚫ LFI — `includes/Ajax.php:783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -783 +783 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_intersect( $ids, (array) sanitize_text_field( wp_unslash( $_GET['include'] ) ) );
```

---

```
======================================
Round Summary

Target:          dokan-lite
Version:         5.0.10
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      if ( ! empty( $_GET['include'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
