<?php
// Autoloader for use without Composer:  require __DIR__ . '/latchberry-php/src/autoload.php';
foreach (['LatchberryException', 'Envelope', 'Result', 'Http', 'Fingerprint', 'Webhooks', 'Latchberry', 'LatchberryAdmin', 'Admin'] as $f) {
    require_once __DIR__ . '/' . $f . '.php';
}
