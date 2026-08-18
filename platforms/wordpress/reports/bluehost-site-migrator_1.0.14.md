# Vulnerability Scan Report — `bluehost-site-migrator` v1.0.14

- Generated: 2026-08-18 07:41:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a58b046ce2bde7b1d9700a5ef1a1bdc2a7a9e897e172e58ed6c603a340691227`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/class-rest-can-we-migrate-controller.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-rest-can-we-migrate-controller.php
+++ b/includes/class-rest-can-we-migrate-controller.php
@@ -51 +51 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'bh_site_migration_geo_data', $geo );
```

### 🟠 OPTIONS_WRITE — `includes/class-rest-can-we-migrate-controller.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-rest-can-we-migrate-controller.php
+++ b/includes/class-rest-can-we-migrate-controller.php
@@ -52 +52 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'bh_site_migration_country_code', bh_site_migrator_data_get( $geo, 'country.code', '' ) );
```

---

```
======================================
Round Summary

Target:          bluehost-site-migrator
Version:         1.0.14
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'bh_site_migration_geo_data', $geo );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
