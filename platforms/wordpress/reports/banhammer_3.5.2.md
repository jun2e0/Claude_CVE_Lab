# Vulnerability Scan Report — `banhammer` v3.5.2

- Generated: 2026-07-28 08:20:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b18b7393899e64c75e2f88c6b824da9674c21c95dde5702593c4a65327fa24e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🔵 RCE — `inc/armory-ajax.php:13` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/armory-ajax.php
+++ b/inc/armory-ajax.php
@@ -13 +13 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $vars ) + allowlist
 	extract($vars); // $wpdb, $table, $items, $type, $bulk, $sort, $order, $search, $filter, $status, $fx, $jump, $count, $limit, $offset, $toggle
```

### 🔵 RCE — `inc/tower-ajax.php:13` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/tower-ajax.php
+++ b/inc/tower-ajax.php
@@ -13 +13 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $vars ) + allowlist
 	extract($vars); // $wpdb, $table, $default, $tower, $sort, $type, $bulk, $items, $demo
```

### ⚪ SQLI — `inc/armory-ajax.php:326` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/armory-ajax.php
+++ b/inc/armory-ajax.php
@@ -326 +326 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 	$count = $wpdb->get_var("SELECT COUNT(*) FROM ". $table . $where);
```

### ⚪ SQLI — `inc/armory-ajax.php:364` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/armory-ajax.php
+++ b/inc/armory-ajax.php
@@ -364 +364 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 	$count = $wpdb->get_var("SELECT COUNT(*) FROM ". $table . $where);
```

---

```
======================================
Round Summary

Target:          banhammer
Version:         3.5.2
Finding:         rce via extract
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      extract($vars); // $wpdb, $table, $items, $type, $bulk, $sort, $order, $search, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
