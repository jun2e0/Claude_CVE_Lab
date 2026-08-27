<?php
// Fix Elementor page setup and test rendering
define('RT_BW_BASE', rtrim(str_replace('localhost:8080', 'host.docker.internal:8080', home_url()), '/'));

$admin_page = 825;
$contrib_page = 826;

// Add missing Elementor meta
foreach (array($admin_page, $contrib_page) as $pid) {
    update_post_meta($pid, '_elementor_template_type', 'wp-page');
    update_post_meta($pid, '_elementor_edit_mode', 'builder');
    update_post_meta($pid, '_elementor_css', '');
    // Elementor also needs _wp_page_template
    update_post_meta($pid, '_wp_page_template', 'elementor_header_footer');
    echo "[+] Fixed meta for page $pid\n";
}

// Check data
$data = get_post_meta($admin_page, '_elementor_data', true);
echo "[*] Data type: " . gettype($data) . "\n";
echo "[*] Data preview: " . substr($data, 0, 200) . "\n";

// Try fetching
$url = str_replace('http://localhost:8080', 'http://host.docker.internal:8080', get_permalink($admin_page));
$resp = wp_remote_get($url, array('cookies' => array()));
$html = wp_remote_retrieve_body($resp);
$code = wp_remote_retrieve_response_code($resp);
echo "[*] HTTP $code, length=" . strlen($html) . "\n";

// Check for elementor content
if (strpos($html, 'elementor') !== false) {
    echo "[+] 'elementor' found in HTML\n";
}
if (strpos($html, 'bw-gsap') !== false) {
    echo "[+] 'bw-gsap' found in HTML\n";
}
if (strpos($html, 'gsap.timeline') !== false) {
    echo "[+] 'gsap.timeline' found in HTML\n";
}
if (strpos($html, 'GSAP_XSS') !== false) {
    echo "[+] 'GSAP_XSS' found — XSS renders!\n";
}
if (strpos($html, 'bw-eg') !== false) {
    echo "[+] 'bw-eg' class found\n";
}
if (strpos($html, 'bw-gsap-code-box') !== false) {
    echo "[+] 'bw-gsap-code-box' div found — widget rendered!\n";
}

// Extract elementor section from HTML
if (preg_match('/class="[^"]*elementor[^"]*"/', $html, $m)) {
    echo "[*] Elementor class: " . $m[0] . "\n";
}

// Show a chunk around any elementor content
$pos = strpos($html, 'elementor');
if ($pos !== false) {
    echo "[*] HTML around 'elementor': " . substr($html, max(0,$pos-50), 300) . "\n";
}
