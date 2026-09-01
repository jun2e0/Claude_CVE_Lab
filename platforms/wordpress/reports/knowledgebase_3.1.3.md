# Vulnerability Scan Report — `knowledgebase` v3.1.3

- Generated: 2026-09-01 00:42:14Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c46d662d7ffd90df5dab3cc5a5ed7e61378274a23fda512d98199951711d1db`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/admin/settings/class-metabox-api.php:200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-metabox-api.php
+++ b/includes/admin/settings/class-metabox-api.php
@@ -200 +200 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_meta[ $id ] ) + allowlist
 $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
```

### 🔵 LFI — `includes/admin/class-import-export.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-import-export.php
+++ b/includes/admin/class-import-export.php
@@ -125 +125 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw      = file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/importers/class-basepress-importer.php:663` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wzkb_post_icon, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          knowledgebase
Version:         3.1.3
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
