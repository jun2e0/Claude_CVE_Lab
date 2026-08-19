# Vulnerability Scan Report — `abwp-simple-counter` v1.0.3

- Generated: 2026-08-19 01:51:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3038bf360bc5466a4a0dc8686143d3251ab78e6922a04ac54543243c69780f1b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |

## Findings (candidates / confirmed)

### 🔶 XSS — `simple-counter.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=abwp_sc_yandex_webmaster)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-counter.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=abwp_sc_google_search_console)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-counter.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=abwp_sc_yandex_metrika)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-counter.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=abwp_sc_google_analytics)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-counter.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=abwp_sc_yandex_metrika)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-counter.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=abwp_sc_google_analytics)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          abwp-simple-counter
Version:         1.0.3
Finding:         xss via echo
Status:          axis_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      echo htmlspecialchars_decode(get_option('abwp_sc_yandex_webmaster'))."\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
