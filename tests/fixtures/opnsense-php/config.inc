<?php

/* Stand-in for OPNsense's config.inc: $config is read from and written back to MSP_TEST_CONFIG. */

require_once('msp_test.inc');

$config = json_decode(file_get_contents(getenv('MSP_TEST_CONFIG')), true, 64, JSON_THROW_ON_ERROR);

function write_config($desc = '', $backup = true)
{
    global $config;
    file_put_contents(getenv('MSP_TEST_CONFIG'), json_encode($config));
    msp_test_record('write_config', $desc);
}
