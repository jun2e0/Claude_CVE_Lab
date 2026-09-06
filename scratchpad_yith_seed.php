<?php
// Seed a simple product + a yith_bundle containing 1x of it, then report the bundled_item_id keys.
if ( ! function_exists('wc_get_product') ) { echo "WC not loaded\n"; return; }

$widget_id = (int) get_option('rt_yith_widget');
if ( ! $widget_id || ! wc_get_product($widget_id) ) {
    $w = new WC_Product_Simple();
    $w->set_name('RT Widget');
    $w->set_regular_price('10');
    $w->set_manage_stock(true);
    $w->set_stock_quantity(5);
    $w->set_stock_status('instock');
    $widget_id = $w->save();
    update_option('rt_yith_widget', $widget_id);
}
echo "widget_id=$widget_id price=".wc_get_product($widget_id)->get_price()." stock=".wc_get_product($widget_id)->get_stock_quantity()."\n";

$bundle_id = (int) get_option('rt_yith_bundle');
if ( ! $bundle_id || ! wc_get_product($bundle_id) ) {
    // create as yith_bundle type
    $post_id = wp_insert_post(array('post_title'=>'RT Bundle','post_status'=>'publish','post_type'=>'product'));
    wp_set_object_terms($post_id, 'yith_bundle', 'product_type');
    update_post_meta($post_id, '_price', '30');
    update_post_meta($post_id, '_regular_price', '30');
    update_post_meta($post_id, '_yith_wcpb_bundle_data', array(
        1 => array('product_id'=>$widget_id, 'quantity'=>1, 'hide_thumbnail'=>'no'),
    ));
    update_option('rt_yith_bundle', $post_id);
    $bundle_id = $post_id;
}
$bundle = wc_get_product($bundle_id);
echo "bundle_id=$bundle_id type=".$bundle->get_type()." price=".$bundle->get_price()."\n";
$items = $bundle->get_bundled_items();
foreach ($items as $bid => $it) {
    echo "  bundled_item_id=$bid product_id=".$it->product_id." default_qty=".$it->get_quantity()."\n";
}
