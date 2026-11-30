<?php

/* Shared by the stand-ins: every OPNsense call the scripts make is appended to MSP_TEST_CALLS. */

function msp_test_record(string $call, ...$args): void
{
    file_put_contents(getenv('MSP_TEST_CALLS'), json_encode([$call, ...$args]) . "\n", FILE_APPEND);
}
