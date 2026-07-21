# Products Compare for WooCommerce — Unauthenticated Cookie-based XSS (low severity)

- **Plugin:** Products Compare for WooCommerce (`products-compare-for-woocommerce`)
- **Version tested:** 3.6.3 (latest at time of test)
- **Environment:** local Docker — WordPress 6.x / PHP 8.3 / WooCommerce, `http://localhost:8080` only
- **Class:** Reflected/DOM Cross-Site Scripting (CWE-79), unauthenticated
- **Status:** Sink **CONFIRMED executing** in-browser; **practical severity LOW** (delivery limited — see caveat)
- **Date:** 2026-07-17

> Internal research record. Handle per the project's Responsible Disclosure policy — not for
> external publication before author notification + patch / 90-day grace.

## Summary

Both the `[br_compare_table]` shortcode and the compare-page `the_content` filter build a URL from the
`br_products_compare` **cookie** using `add_query_arg()` and echo it **unescaped** into a `<script>`
JavaScript-string context (and into a `data-url="…"` HTML attribute). Because `add_query_arg()` does not
HTML-encode its input, an attacker who controls that cookie can break out of the `<script>` block and run
arbitrary JavaScript, unauthenticated, on any page that renders the compare table.

**Honest severity caveat:** the injection channel is a cookie the server only ever *reads* — it is set
purely client-side by the plugin's own JS from clicked product IDs. There is no server-side `setcookie()`
from a request parameter. So without a separate cookie-injection/fixation, sibling-subdomain, or chained
same-origin vector, this is effectively **self-XSS**. It is a genuine missing-output-escaping bug that
should be patched, but it is **not** a one-click reflected XSS and must not be rated as such.

## Root cause

`main.php` (two identical sinks):

```php
// shortcode() — [br_compare_table]
$br_compare_uri = add_query_arg('compare',
    (empty($_COOKIE['br_products_compare']) ? '' : $_COOKIE['br_products_compare']),
    home_url($wp->request));                                  // :458  (no encoding)
...
var br_compare_uri = "<?php echo $br_compare_uri; ?>";        // :471  JS-string, unescaped
...
<div class="addthis_sharing_toolbox" data-url="<?php echo $br_compare_uri; ?>"></div>  // :485  HTML attr

// compare_page() — the_content filter on the configured compare page
$br_compare_uri = add_query_arg('compare', ... $_COOKIE['br_products_compare'] ..., get_page_link($page));  // :505
var br_compare_uri = "<?php echo $br_compare_uri; ?>";        // :509
<div ... data-url="<?php echo $br_compare_uri; ?>"></div>     // :523
```

`add_query_arg()` returns the value verbatim (URL-decoded, not HTML/JS-escaped). It is echoed with no
`esc_url()` / `esc_js()` / `esc_attr()`.

## Why WP magic-quotes does not save it

WordPress `wp_magic_quotes()` runs `addslashes()` on `$_COOKIE`, escaping `"`, `'`, `\`, NUL. Inside a
`<script>` element you do **not** need a quote to break out — the HTML parser ends the script at the first
literal `</script>`. A **quote-free** payload therefore passes through magic-quotes untouched and executes:

```
</script><script>window.__XSS_FIRED=document.domain</script>
```

For the `data-url="…"` attribute sink, `">` also breaks out: HTML attribute parsing treats the magic-quotes
backslash as a literal character and the `"` still closes the attribute.

## Reproduction (local lab)

1. Activate WooCommerce + the plugin; create one product (id `16`); create a page containing
   `[br_compare_table]` (id `14`).
2. Unauthenticated, set the cookie and load the compare page with a valid product so the table renders:
   ```
   Cookie: br_products_compare=%3C%2Fscript%3E%3Cscript%3Ewindow.__XSS_FIRED%3Ddocument.domain%3C%2Fscript%3E
   GET /?page_id=14&compare=16
   ```
3. Observed rendered HTML:
   ```html
   <script>
   var br_compare_uri = "http://localhost:8080?compare=</script><script>window.__XSS_FIRED=document.domain</script>";
   </script>
   ```
   The parser closes the plugin's `<script>` at the injected `</script>` and executes the injected element.
   Verified in a real browser: `window.__XSS_FIRED === "localhost"` (i.e. `document.domain`) — arbitrary JS ran.

(An earlier probe using single quotes in the payload failed **only** because magic-quotes escaped them to
`\'`, an invalid JS token; a quote-free payload works. This is a property of the test payload, not a
mitigation.)

## Delivery analysis (why LOW)

- `grep setcookie` across the plugin: the server never writes `br_products_compare` from any request input.
- The cookie is set only by `js/products_compare.js` (`jQuery.cookie('br_products_compare', value, {domain: document.domain})`) from product IDs the visitor clicks.
- `$_GET['compare']` is only `explode()`'d into product IDs for `wc_get_product()` lookups — it is **not**
  echoed into the reflected URL, so there is no direct request-parameter reflection.

Practical exploitation therefore requires the attacker to plant the payload into the victim's cookie by some
**other** means (cookie injection/fixation, a controlled sibling subdomain setting a domain-scoped cookie,
or another same-origin script-injection to chain). On its own it is self-XSS → low severity.

## Patch

Escape at every output, matching context:

```php
// URL / JS-string context (:471, :509)
var br_compare_uri = "<?php echo esc_url( $br_compare_uri ); ?>";
// (or) var br_compare_uri = <?php echo wp_json_encode( $br_compare_uri ); ?>;

// HTML attribute context (:485, :523)
<div class="addthis_sharing_toolbox" data-url="<?php echo esc_url( $br_compare_uri ); ?>"></div>
```

`esc_url()` is the correct primitive here (the value is a URL); it neutralises `<`, `>`, `"` and strips the
`</script>` breakout. Additionally, validate the compare list to integer IDs before use.

## References

- WordPress: `add_query_arg()` / `remove_query_arg()` do not escape — always pass through `esc_url()`.
- CWE-79. OWASP XSS Prevention Cheat Sheet (script-context / attribute-context rules).
