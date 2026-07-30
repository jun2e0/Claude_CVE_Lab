# Vulnerability Scan Report — `venomaps` v2.1.5

- Generated: 2026-07-30 00:39:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7ab405aaa27b58600f11f7caf9bb414a95e1f02f4107fe60a7b2a8fde9fb983`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `include/class-venomaps-plugin.php:322` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vmap_set_csv`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_csv() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `include/class-venomaps-plugin.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-venomaps-plugin.php
+++ b/include/class-venomaps-plugin.php
@@ -387 +387 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, array( 'timeout' => 15 ) );
```

### ⚫ DESERIALIZE — `include/class-venomaps-plugin.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-venomaps-plugin.php
+++ b/include/class-venomaps-plugin.php
@@ -485 +485 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta( $new_post_id, $meta_key, maybe_unserialize( $meta_value ) );
```

---

```
======================================
Round Summary

Target:          venomaps
Version:         2.1.5
Finding:         broken_access_control via authed-ajax:vmap_set_csv
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_vmap_set_csv -> set_csv()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
