export const meta = {
  name: 'mvdp-engine1-fanout-73885',
  description: 'mVDP round 2: fan out engine1 manual source review across 10 Patchstack-mVDP targets, hunting VDP classes',
  phases: [ { title: 'Engine1 read' } ],
}

const WS = 'C:/Users/wnsgm/Desktop/Claude_CVE_Lab'

const SHARED = `You are ENGINE 1 — the actual verdict authority in this project's pipeline. Your job is a STRUCTURED MANUAL SOURCE-CODE REVIEW of one WordPress plugin, hunting real, exploitable vulnerabilities. The automated scanners are only a recon map + backstop; YOU decide what is real by reading the code.

## CRITICAL TOOL RULES
- The plugin source lives under ${WS}/platforms/wordpress/plugins/<slug>/ which is .gitignored. The Grep TOOL respects .gitignore and returns a FALSE "0 matches" for this source. NEVER use the Grep tool on the plugin. ALWAYS use the Bash tool with 'grep -rn' or 'rg --no-ignore -n'. Use ABSOLUTE paths (the Bash cwd persists between calls and drifts).
- Read actual files with the Read tool once grep points you at a location. Read the WHOLE function around each candidate, not just the matched line — impact is often 3 lines below the sink.
- DO NOT write any files. DO NOT run Docker, wp-cli, or any dynamic/exploit test. DO NOT create PoC code. This is READ-ONLY static analysis. Dynamic confirmation happens later in the main loop — you only produce candidates + a dynamic_test_hint for each.

## mVDP VENUE — this target is Patchstack managed-VDP registered
Because this plugin is on the Patchstack mVDP list, classes that STANDARD bug-bounty programs reject are IN SCOPE here. Hunt these aggressively (they are your differentiator), on top of the always-in classes:
- Always-in (highest value, no conditions): SQL Injection, RCE, PHP Object Injection (unserialize of attacker data + a gadget).
- mVDP-opened (normally OUT, IN here): contributor/author-level Stored XSS; IDOR touching orders / attachments / tickets / events / bookings / invoices / payments / tokens; SSRF with measurable impact; payment / pricing / order / cart / credit manipulation.
- Also report (WPScan-worthy even if not mVDP): unauth option writes, arbitrary file upload/read/delete, auth bypass, privilege escalation, missing-authorization sensitive writes.

## VDP class checklist (what to confirm while reading)
- SQLi: attacker input concatenated into a query without \\$wpdb->prepare / proper escaping. Confirm the input reaches the query string.
- XSS: stored (echoed later without esc_*) or reflected with JS actually executing. Note the privilege needed to inject and where it renders (site-wide vs admin-only).
- SSRF: user-controlled scheme+host+path into wp_remote_* / curl_* / fsockopen / file_get_contents('http…'). Note whether the RESPONSE BODY is returned (read-SSRF, high impact) vs only an error string (blind). Note the HTTP stack (wp_safe_remote_* blocks internal; raw curl_* is not blocked and bypasses pre_http_request filters).
- RCE / LFI: attacker controls a path/filename reaching include/require/file ops or a callable. Report location ONLY, do not build a PoC.
- Upload: attacker controls BOTH path and extension; executable extension actually writable (blacklist gaps: phar/pht/php7/.htaccess).
- BAC/IDOR: unauthenticated or low-priv path reaching a sensitive sink. B-type (unauth reaches credential option read / secret / password hash / token / backup file) is top priority. A-type (logged-in gate, low impact) is lower — still note it.
- Object Injection: unserialize()/maybe_unserialize() on attacker-controlled bytes.

## ENTRY POINTS to enumerate (grep for these, then check EACH for auth+nonce+capability guard)
- add_action('wp_ajax_...') and especially add_action('wp_ajax_nopriv_...')
- register_rest_route(... 'permission_callback' => ...)  — a __return_true or missing callback is a red flag
- add_action('admin_post_...') / admin_post_nopriv_
- add_shortcode(...) that reads \\$_GET/\\$_POST/\\$_REQUEST
- init / template_redirect / wp_loaded handlers that read request input
- form handlers, upload handlers, webhook/callback/payment endpoints

## OUTPUT DISCIPLINE
- Fill class_coverage with ONE line per class stating candidate count + how far you read. "candidate 0 (read all N ajax handlers)" is different from "not looked". Be honest.
- For every candidate: real file + line, the exact privilege the attacker needs (read the guard, don't assume), the source→sink flow, whether a nonce/capability guard is present, why it qualifies (and whether mVDP-IN or WPScan-only), a confidence (high/medium/low), and a concrete dynamic_test_hint (what request as which role would confirm it in a local Docker WP).
- Do NOT invent findings. If the plugin is trivial/clean after a thorough read, return an empty candidates list and say so in notes. A confident "clean, here is what I read" is a valid, valuable result.
`

const SCHEMA = {
  type: 'object', additionalProperties: false,
  required: ['slug','version','summary','class_coverage','candidates','notes'],
  properties: {
    slug: { type: 'string' }, version: { type: 'string' },
    summary: { type: 'string' },
    class_coverage: { type: 'object', additionalProperties: false,
      required: ['ssrf','xss','sqli','rce_lfi','upload','bac_idor','poi','other'],
      properties: { ssrf:{type:'string'}, xss:{type:'string'}, sqli:{type:'string'}, rce_lfi:{type:'string'}, upload:{type:'string'}, bac_idor:{type:'string'}, poi:{type:'string'}, other:{type:'string'} } },
    candidates: { type: 'array', items: { type:'object', additionalProperties:false,
      required:['class','title','file','line','entry','route','sink','guard','flow','why_qualifies','confidence','dynamic_test_hint'],
      properties: { class:{type:'string'}, title:{type:'string'}, file:{type:'string'}, line:{type:'integer'}, entry:{type:'string'}, route:{type:'string'}, sink:{type:'string'}, guard:{type:'string'}, flow:{type:'string'}, why_qualifies:{type:'string'}, confidence:{type:'string'}, dynamic_test_hint:{type:'string'} } } },
    notes: { type: 'string' },
  },
}

const TARGETS = [
  { slug:'ppv-live-webcams', version:'7.5.11', effort:'high',
    signal:'⭐ HIGHEST surface 275.5. engine1=21, engine7 axes 59 stars (poi=34, sqli=4, ssrf=2, rce=3, upload=3, xss=5, authbypass=5), engine8 sweep=26 entry / 19 NO-GUARD, unauth_critical=1, vdp_accepted=13. Paid Videochat turnkey site: payment/credit/token flows, webcam session handlers, model/user IDOR, tipping/credit manipulation (all mVDP-IN). Prioritise the 19 NO-GUARD entry points and any nopriv AJAX touching credits/payments/tokens/user records. 54 php / 56k loc.' },
  { slug:'wp-w3all-phpbb-integration', version:'3.0.9', effort:'high',
    signal:'⭐ surface 215.25. engine1=41, engine7 sqli=19 stars, semgrep=80, xss=59, vdp=34. phpBB<->WP DB bridge: hunt SQLi where WP request data is concatenated into phpBB (or WP) queries, plus the wp_signon login handler ($_POST w3all_username/password, cap:none). SSO/session bridging = auth bypass surface. 36 php / 11k loc.' },
  { slug:'ai-flash-tune', version:'1.0.3', effort:'high',
    signal:'⭐ surface 83.5. engine1=13, engine1b dataflow=16, vdp_high=12, engine7 upload=1, engine8 sweep=24 / 1 NO-GUARD. AI plugin: API-key option exposure via unauth endpoints, SSRF (user-controlled model/endpoint host into wp_remote_*/curl), file upload/write of AI outputs, prompt/settings option writes. Read the dataflow-flagged paths fully. 33 php / 15k loc.' },
  { slug:'email-essentials', version:'6.0.6', effort:'high',
    signal:'surface 12.0, vdp_high=2. engine1=2, engine1b dataflow=2, engine8 sweep=3 entry / 3 NO-GUARD. Email plugin: hunt the 3 NO-GUARD entry points, header injection / open mail relay, SMTP-credential option exposure, and any test-send handler that fetches URLs (SSRF). 70 php / 16.6k loc.' },
  { slug:'handmade-dropshipping-for-etsy-and-woo', version:'1.0.9', effort:'high',
    signal:'surface 7.5, vdp_accepted=2. engine8 sweep=4 entry / 1 NO-GUARD, semgrep=2. Etsy<->Woo dropshipping: OAuth/API-key storage + exposure, SSRF via product-import URL fetch, IDOR on imported orders/products, webhook handlers. 26 php / 11.7k loc.' },
  { slug:'flexible-ean-for-woocommerce', version:'2.0.13', effort:'high',
    signal:'surface 0.0 but engine7 poi=2 (both vendor-suppressed). WooCommerce EAN/barcode: check product-meta write handlers, any nopriv AJAX for barcode lookup (SSRF/IDOR), and CSV import. 609 php / 43k loc (heavy vendor — focus non-vendor plugin code).' },
  { slug:'redis-woo-dynamic-pricing-and-discounts', version:'1.0.23', effort:'high',
    signal:'surface 0.0 but WooCommerce dynamic PRICING → payment/pricing/cart manipulation is mVDP-IN. Read every AJAX/handler that sets prices/discounts/rules and check for missing capability checks; look for IDOR letting a customer apply another wholesale/discount pricing role. 19 php / 6.9k loc.' },
  { slug:'taboola', version:'3.1.0', effort:'high',
    signal:'surface 0.0. Taboola ad integration: small (5 php / 3.6k loc) — read it fully. Check settings save handlers, any URL/feed fetch (SSRF), and account/publisher-id option writes without nonce/cap.' },
  { slug:'yoast-comment-hacks', version:'2.1.6', effort:'medium',
    signal:'surface 0.0, engine8 sweep=1 entry. Comment plugin: check comment-processing hooks, any nopriv handler, email-to-commenter (header injection), and settings writes. 18 php / 2.8k loc.' },
  { slug:'hestia-nginx-cache', version:'2.4.4', effort:'medium',
    signal:'surface 0.0, engine8 sweep=1 entry. Nginx cache purge plugin (8 php / 598 loc) — tiny, read in full. Check the cache-purge handler for missing auth/nonce (unauth cache purge = DoS-ish) and any path/file op (arbitrary file delete via purge path).' },
]

phase('Engine1 read')

const results = await parallel(TARGETS.map(t => () =>
  agent(
    `${SHARED}\n\n## YOUR TARGET\nslug: ${t.slug}\nversion: ${t.version}\nsource dir (ABSOLUTE): ${WS}/platforms/wordpress/plugins/${t.slug}/\n\n## AUTOMATED RECON SIGNAL (a map, not a verdict)\n${t.signal}\n\nRead the source now. Enumerate entry points with Bash grep, read each guarded/unguarded handler, trace source->sink, and return your structured findings. Remember: use Bash grep (never the Grep tool) and absolute paths; write nothing; run no dynamic tests.`,
    { label: `e1:${t.slug}`, phase: 'Engine1 read', schema: SCHEMA, effort: t.effort, agentType: 'general-purpose' }
  )
))

return { results: results.filter(Boolean) }
