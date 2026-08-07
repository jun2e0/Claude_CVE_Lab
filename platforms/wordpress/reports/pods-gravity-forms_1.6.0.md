# Vulnerability Scan Report — `pods-gravity-forms` v1.6.0

- Generated: 2026-08-07 09:52:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9dc357a99e06677a9bf4292698862b7543697d75e4468cbf710190f4724b573f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/Pods_GF.php:2507` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/Pods_GF.php
+++ b/includes/Pods_GF.php
@@ -2507 +2507 @@
+									// FIX: json_decode($list) OR unserialize($list, ['allowed_classes' => false])
 									$list = maybe_unserialize( $value_override );
```

### 🟢 RCE — `includes/Pods_GF.php:2514` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Pods_GF.php
+++ b/includes/Pods_GF.php
@@ -2514 +2514 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $list ) + allowlist
 $list = call_user_func_array( 'array_merge', $list );
```

### 🟣 BROKEN_ACCESS_CONTROL — `pods-gravity-forms.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pods_gf_save_for_later`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler pods_gf_save_for_later_ajax() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Pods_GF.php:3490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in get_gf_field_value (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/functions.php:208` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler pods_gf_save_for_later_ajax is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_pods_gf_save_for_later,wp_ajax_pods_gf_save_for_later and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pods-gravity-forms
Version:         1.6.0
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $list = maybe_unserialize( $value_override );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
