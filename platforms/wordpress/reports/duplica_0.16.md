# Vulnerability Scan Report — `duplica` v0.16

- Generated: 2026-10-06 11:05:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5acc6943f482f270682873713558edb56ad8c0d56dccbd55fd610d57e3d6ba05`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `src/AJAX.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/AJAX.php
+++ b/src/AJAX.php
@@ -129 +129 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value = maybe_unserialize( $value );
```

### 🟢 PRIVILEGE_ESCALATION — `src/AJAX.php:125` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/src/AJAX.php
+++ b/src/AJAX.php
@@ -125 +125 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $new_user_id = wp_insert_user( $userdata );
```

---

```
======================================
Round Summary

Target:          duplica
Version:         0.16
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $value = maybe_unserialize( $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
