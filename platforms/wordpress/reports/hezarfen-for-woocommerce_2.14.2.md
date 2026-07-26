# Vulnerability Scan Report — `hezarfen-for-woocommerce` v2.14.2

- Generated: 2026-07-26 03:05:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `955ee105aa5a8ba6b4494371d7648a7dec927a090f020acd83b2d5964523270a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hezarfen.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hezarfen_dismiss_roadmap_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_dismiss_roadmap_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hezarfen.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hezarfen_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_dismiss_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hezarfen.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hezarfen_dismiss_theme_checkout_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_dismiss_theme_checkout_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hezarfen.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hezarfen_dismiss_hosting_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_dismiss_hosting_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `packages/manual-shipment-tracking/includes/courier-companies/class-hepsijet-integration.php:1103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/packages/manual-shipment-tracking/includes/courier-companies/class-hepsijet-integration.php
+++ b/packages/manual-shipment-tracking/includes/courier-companies/class-hepsijet-integration.php
@@ -1103 +1103 @@
+            // FIX: use an allowlist; validate_file($payload_json) and restrict to a known base dir
             $payload_json = file_get_contents( 'php://input' );
```

### ⚫ XSS — `api/get-mahalle-data.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/api/get-mahalle-data.php
+++ b/api/get-mahalle-data.php
@@ -34 +34 @@
+	// FIX: esc_html( $requested_data_type )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( hez_mahalle_get_data( $requested_data_type, $city_plate_number, $district, $return_nbrhood_ids ) );
```

---

```
======================================
Round Summary

Target:          hezarfen-for-woocommerce
Version:         2.14.2
Finding:         broken_access_control via authed-ajax:hezarfen_dismiss_roadmap_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_hezarfen_dismiss_roadmap_notice -> handle_dismiss_roadmap_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
