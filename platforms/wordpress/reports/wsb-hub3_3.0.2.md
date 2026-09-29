# Vulnerability Scan Report — `wsb-hub3` v3.0.2

- Generated: 2026-09-29 23:41:44Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43ba978c06538ba2e54748625e476207a03e4b046d026fdf54f3eca7cfcc4504`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 9 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-wsb-hub3-public.php:268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_description_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:295` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_barcode_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:302` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_barcode_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:329` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_description_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:355` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_barcode_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:362` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_barcode_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:384` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_description_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wsb-hub3-public.php:410` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wsb_hub3_barcode_text)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `public/class-wsb-hub3-public.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wsb_hub3_update_barcode_meta (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wsb-hub3
Version:         3.0.2
Finding:         xss via echo
Status:          axis_review
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo "<p class='barcode-text'>" . wptexturize(get_option( 'wsb_hub3_description_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
