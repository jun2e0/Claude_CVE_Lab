# Vulnerability Scan Report — `sql-executioner` v1.4

- Generated: 2026-12-10 10:01:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0896a5c394d4e9ae77d0a8721415eb107bfc1f7673d895bccc318c433bc387a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 SQLI — `sql-executioner.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `mysqli_query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sql-executioner.php
+++ b/sql-executioner.php
@@ -93 +93 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $rst )   /* never interpolate raw */
 		if ( $rst = mysqli_query( $this->db, $sql ) ) {
```

---

```
======================================
Round Summary

Target:          sql-executioner
Version:         1.4
Finding:         sqli via mysqli_query
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ( $rst = mysqli_query( $this->db, $sql ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
