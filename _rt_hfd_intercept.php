<?php
/*
Plugin Name: RT HFD outbound interceptor (research only - DELETE AFTER TEST)
Description: Blocks every outbound HTTP request and records it locally, so no third-party
             infrastructure is ever contacted while verifying the hfd-epost-integration finding.
*/
add_filter('pre_http_request', function ($preempt, $args, $url) {
    $line = date('c') . " " . (isset($args['method']) ? $args['method'] : 'GET') . " " . $url . "\n";
    $line .= "  headers: " . wp_json_encode(isset($args['headers']) ? $args['headers'] : array()) . "\n";
    $body = isset($args['body']) ? $args['body'] : '';
    if (!is_string($body)) { $body = wp_json_encode($body); }
    $line .= "  body: " . substr($body, 0, 4000) . "\n\n";
    file_put_contents('/var/www/html/wp-content/rt_http_log.txt', $line, FILE_APPEND);
    return array(
        'headers'  => array(),
        'body'     => '{"ShipmentNumber":"RT-BLOCKED","RandomNumber":"0000","Errors":[]}',
        'response' => array('code' => 200, 'message' => 'OK'),
        'cookies'  => array(),
        'filename' => null,
    );
}, 10, 3);
