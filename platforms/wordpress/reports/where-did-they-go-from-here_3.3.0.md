# Vulnerability Scan Report — `where-did-they-go-from-here` v3.3.0

- Generated: 2026-08-21 04:23:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6eabefca5b636e7813924a82183f7ff467461865af56d07157ef547e7c502035`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/admin/settings/class-metabox-api.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-metabox-api.php
+++ b/includes/admin/settings/class-metabox-api.php
@@ -198 +198 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_meta[ $id ] ) + allowlist
 $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
```

### 🟢 DESERIALIZE — `includes/class-top-tracked.php:65` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-top-tracked.php
+++ b/includes/class-top-tracked.php
@@ -65 +65 @@
+// FIX: json_decode($followed_ids) OR unserialize($followed_ids, ['allowed_classes' => false])
 $followed_ids = maybe_unserialize( $followed_ids );
```

### 🔵 LFI — `includes/admin/class-tools-page.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-tools-page.php
+++ b/includes/admin/class-tools-page.php
@@ -247 +247 @@
+		// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 		$settings = (array) json_decode( file_get_contents( $import_file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-tracker.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wherego_tracker`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler tracker_parser() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          where-did-they-go-from-here
Version:         3.3.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
