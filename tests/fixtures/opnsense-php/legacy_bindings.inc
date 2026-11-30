<?php

/* Stand-in for the OPNsense classes api_key.php uses; only the user "root" exists. */

namespace {
    require_once('msp_test.inc');
}

namespace OPNsense\Core {
    class Config
    {
        private static ?Config $instance = null;

        public static function getInstance(): Config
        {
            return self::$instance ??= new Config();
        }

        public function lock(): void
        {
            \msp_test_record('lock');
        }

        public function unlock(): void
        {
            \msp_test_record('unlock');
        }

        public function save(): void
        {
            \msp_test_record('save');
        }
    }
}

namespace OPNsense\Auth {
    class ApiKeys
    {
        public function add(): array
        {
            \msp_test_record('apikeys_add');
            return ['key' => 'test-key', 'secret' => 'test-secret'];
        }
    }

    class User
    {
        public function getUserByName(string $name): ?object
        {
            if ($name !== 'root') {
                return null;
            }
            $user = new \stdClass();
            $user->apikeys = new ApiKeys();
            return $user;
        }

        public function serializeToConfig($validateFullModel = false, $disable_validation = false): void
        {
            \msp_test_record('serializeToConfig', $validateFullModel, $disable_validation);
        }
    }
}
