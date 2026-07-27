# Vulnerability Scan Report — `analogwp-templates` v2.6.5

- Generated: 2026-07-27 04:40:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `219c03375bffee36f4849cadaac092581dd136d4a8e25790c717da2d2e83cc4c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `inc/api/class-local.php:161` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/api/class-local.php
+++ b/inc/api/class-local.php
@@ -161 +161 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 return new WP_REST_Response( wp_json_encode( maybe_unserialize( $data ) ), 200 );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-elementor.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elementor_library_direct_actions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax maybe_add_elementor_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          analogwp-templates
Version:         2.6.5
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      return new WP_REST_Response( wp_json_encode( maybe_unserialize( $data ) ), 200 )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
