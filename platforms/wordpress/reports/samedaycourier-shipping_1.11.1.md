# Vulnerability Scan Report — `samedaycourier-shipping` v1.11.1

- Generated: 2026-08-10 05:16:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8d4ee22e5cf5a0e0d721f9be623d3f13d631c1bd3c2e19ed0e5083b5e086d220`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/samedaycourier-service-instance.php:70` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/samedaycourier-service-instance.php
+++ b/classes/samedaycourier-service-instance.php
@@ -70 +70 @@
+                        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                         <div> <?php echo $this->createServiceForm( $_GET['id'] ); ?> </div>
```

### ⚪ XSS — `samedaycourier-shipping.php:662` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/samedaycourier-shipping.php
+++ b/samedaycourier-shipping.php
@@ -662 +662 @@
+    // FIX: esc_html( $_POST['countyId'] )   /* or esc_attr / wp_kses_post depending on context */
     wp_send_json(SamedayCourierHelperClass::getCities($_POST['countyId'])); die();
```

### 🔶 PHP_OBJECT_INJECTION — `classes/samedaycourier-persistence-data-handler.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=woocommerce_samedaycourier_settings_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `classes/samedaycourier-helper-class.php:850` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in getCities - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/samedaycourier-pickuppoints.php:288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/samedaycourier-pickuppoints.php
+++ b/classes/samedaycourier-pickuppoints.php
@@ -288 +288 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         pageInput.value = '<?php echo esc_js($_GET['page'] ?? ''); ?>';
```

### ⚫ XSS — `classes/samedaycourier-pickuppoints.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/samedaycourier-pickuppoints.php
+++ b/classes/samedaycourier-pickuppoints.php
@@ -312 +312 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=<?php echo esc_attr($_GET['page']); ?>" class="button">Clear Search</a>
```

---

```
======================================
Round Summary

Target:          samedaycourier-shipping
Version:         1.11.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      <div> <?php echo $this->createServiceForm( $_GET['id'] ); ?> </div>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
