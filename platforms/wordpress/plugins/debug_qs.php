<?php
error_reporting(0);
$qs = urldecode($_SERVER['QUERY_STRING']);
$stuff = explode('/', $qs);
echo "QS raw: " . $_SERVER['QUERY_STRING'] . "\n";
echo "QS decoded: " . $qs . "\n";
echo "stuff count: " . count($stuff) . "\n";
foreach ($stuff as $i => $v) echo "  stuff[$i] = '$v'\n";
