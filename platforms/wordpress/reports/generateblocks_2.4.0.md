# Vulnerability Scan Report — `generateblocks` v2.4.0

- Generated: 2026-07-29 03:08:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `30d93297c73fa0130831181d2aa210ba2385eefd61af03f4aa691d6cbdf23ccd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/class-meta-handler.php:448` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $id/$key)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-meta-handler.php
+++ b/includes/class-meta-handler.php
@@ -448 +448 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $meta ) + allowlist
 $meta = $pre_value ? $pre_value : call_user_func( $callable, $id, $parent_name, true );
```

### 🔵 RCE — `includes/class-save-gate.php:495` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-save-gate.php
+++ b/includes/class-save-gate.php
@@ -495 +495 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $rule['applies'] ) + allowlist
 		return (bool) call_user_func( $rule['applies'], $content, $context );
```

### ⚪ RCE — `includes/class-save-gate.php:442` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-save-gate.php
+++ b/includes/class-save-gate.php
@@ -442 +442 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $rule['exempt'] ) + allowlist
 			if ( isset( $rule['exempt'] ) && call_user_func( $rule['exempt'], $content, $context ) ) {
```

---

```
======================================
Round Summary

Target:          generateblocks
Version:         2.4.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $meta = $pre_value ? $pre_value : call_user_func( $callable, $id, $parent_name, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
