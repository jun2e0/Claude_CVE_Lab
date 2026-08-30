# Vulnerability Scan Report — `attachments` v3.5.11

- Generated: 2026-08-28 13:45:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5602ecd84343e72fd439d7822964e253a95e50125585fd11d3135698d3acdd25`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `classes/class.attachments.migrate.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class.attachments.migrate.php
+++ b/classes/class.attachments.migrate.php
@@ -232 +232 @@
+            // FIX: esc_html( $total )   /* or esc_attr / wp_kses_post depending on context */
             <p><?php _e( 'The migration has completed.', 'attachments' ); ?> <strong><?php _e( 'Migrated', 'attachments'); ?>: <?php echo $total; ?></strong>.</p>
```

---

```
======================================
Round Summary

Target:          attachments
Version:         3.5.11
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <p><?php _e( 'The migration has completed.', 'attachments' ); ?> <strong><?php _
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
