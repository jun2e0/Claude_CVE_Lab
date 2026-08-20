"""Record round-1 dynamically confirmed ilab-media-tools findings + chain attempts."""
import sys
sys.path.insert(0, 'scripts')

from rt import kb
from rt.verifier import VerifiedFinding

VF_A = VerifiedFinding(
    plugin='ilab-media-tools', version='4.6.4',
    file='classes/Tools/DynamicImages/DynamicImagesTool.php', line=787,
    vuln_class='broken_access_control',
    sink="update_option('ilab-imgix-presets') / update_option('ilab-imgix-size-presets')",
    code="update_option('ilab-imgix-presets', $presets); update_option('ilab-imgix-size-presets', $sizePresets);",
    engines=['engine1(fanout)', 'engine1b', 'engine2', 'engine3(dynamic)'],
    agreement=True,
    guards=['nopriv:no', 'nonce:no', 'cap:no', 'is_admin(): always-true on admin-ajax'],
    verdict='dynamic_confirmed',
    confidence='high',
    rationale='Subscriber (any logged-in) POST to admin-ajax action=ilab_dynamic_images_new_preset|save_preset|delete_preset persists attacker-controlled prefs to ilab-imgix-presets and can set the site-wide default imgix preset per image size (ilab-imgix-size-presets[<size>]=<attacker-key>). No nonce, no capability check. Only registered when Media Cloud storage+crop+imgix tools are enabled with imgixDomains configured.',
    severity_hint='medium',
    diff='+ if ( ! current_user_can("manage_options") || ! check_ajax_referer("ilab_imgix_presets", "_wpnonce", false) ) wp_send_json_error("forbidden", 403);',
    source='POST $_POST["settings"] (raw array), $_POST["name"], $_POST["key"], $_POST["size"], $_POST["make_default"]',
    verification=[{
        'method': 'dynamic (in-lab, subscriber cookie, host.docker.internal)',
        'result': 'CONFIRMED via DB row wp_options.ilab-imgix-presets contains marker rt-poc-marker-*; ilab-imgix-size-presets[thumbnail]=<attacker-key>',
        'escalation': 'Attempted stored-XSS chain: preset settings become imgix URL query params (URL-encoded, image context) - no HTML sink, no XSS. Attempted SSRF chain: imgix host fixed by admin (imgixDomains) - attacker cannot pivot. Primary impact remains site-wide image-rendering config integrity/availability.'
    }],
    dynamic={
        'status': 'confirmed',
        'target_version': '4.6.4',
        'role': 'subscriber',
        'prerequisites': 'Media Cloud storage enabled with any provider creds set (key+secret+bucket - not validated), imgix tool enabled, mcloud-imgix-domains non-empty',
    },
)

VF_B = VerifiedFinding(
    plugin='ilab-media-tools', version='4.6.4',
    file='classes/Tools/Storage/StorageTool.php', line=3306,
    vuln_class='broken_access_control',
    sink='doRenderStorageInfoMeta echoes bucket/key/url/privacy/bucketLink/pathLink for arbitrary attachment ID',
    code="if ( ! is_admin() ) return; ... doRenderStorageInfoMeta($_POST['id'], true);",
    engines=['engine1(fanout)', 'engine3(dynamic)'],
    agreement=True,
    guards=['nopriv:no', 'nonce:no', 'cap:no', 'is_admin(): always-true on admin-ajax'],
    verdict='dynamic_confirmed',
    confidence='high',
    rationale='Any logged-in user (subscriber+) can POST admin-ajax action=ilab_s3_get_media_info with id=<any attachment>, receiving HTML that discloses the S3 bucket and object key stored in ilab_s3_info meta. Missing current_user_can, missing nonce, missing ownership check. CWE-639 IDOR / CWE-200 information disclosure.',
    severity_hint='low',
    diff='+ if ( ! current_user_can("read_post", (int) $_POST["id"]) || ! check_ajax_referer("ilab_media_info", "_wpnonce", false) ) wp_send_json_error("forbidden", 403);',
    source="POST $_POST['id'] (arbitrary attachment/post ID)",
    verification=[{
        'method': 'dynamic (in-lab, subscriber cookie)',
        'result': 'CONFIRMED: LEAKED_BUCKET=YES LEAKED_KEY=YES on planted attachment with ilab_s3_info meta',
        'escalation': 'Attempted file-exfil pivot from disclosed URL: default usePresignedURLs=false, URL is a location string only; disclosed bucket+key does not itself yield file contents without S3 credentials. No further chain found.'
    }],
    dynamic={
        'status': 'confirmed',
        'target_version': '4.6.4',
        'role': 'subscriber',
        'prerequisites': 'Media Cloud storage enabled (S3 provider creds set, not validated); attachments with ilab_s3_info meta exist',
    },
)

context = {
    'installs': 7000,
    'wordpress': '6.x lab',
    'docker_image': 'rt_wordpress_wp',
    'os': 'linux (docker)',
}

for vf in (VF_A, VF_B):
    eid = kb.record(vf, context=context)
    print(f'recorded {vf.plugin} {vf.file}:{vf.line} -> {eid}')
