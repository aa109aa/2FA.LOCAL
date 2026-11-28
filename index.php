<?php
declare(strict_types=1);

$config = require __DIR__ . '/src/config.php';
date_default_timezone_set($config['timezone'] ?: 'Asia/Shanghai');

require_once __DIR__ . '/src/OtpEngine.php';
require_once __DIR__ . '/src/QrCode.php';
require_once __DIR__ . '/src/SecretStore.php';

$corsOrigin = (string) ($config['cors_origin'] ?? '*');

$sendHeaders = static function (string $contentType) use ($corsOrigin): void {
    header('Content-Type: ' . $contentType);
    header('Access-Control-Allow-Origin: ' . $corsOrigin);
    header('Access-Control-Allow-Methods: GET, POST, PATCH, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key');
};

$sendJson = static function (int $status, array $data) use ($sendHeaders): never {
    http_response_code($status);
    $sendHeaders('application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
};

$sendSvg = static function (int $status, string $svg) use ($sendHeaders): never {
    http_response_code($status);
    $sendHeaders('image/svg+xml; charset=utf-8');
    echo $svg;
    exit;
};

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

if ($method === 'OPTIONS') {
    http_response_code(204);
    header('Access-Control-Allow-Origin: ' . $corsOrigin);
    header('Access-Control-Allow-Methods: GET, POST, PATCH, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key');
    exit;
}

// 解析路由路径：兼容 Nginx 伪静态、PATH_INFO (/index.php/api/...) 与 ?route=/api/...
$routeParam = $_GET['route'] ?? '';
if (is_string($routeParam) && $routeParam !== '') {
    $pathname = '/' . ltrim($routeParam, '/');
} elseif (!empty($_SERVER['PATH_INFO'])) {
    $pathname = '/' . ltrim((string) $_SERVER['PATH_INFO'], '/');
} else {
    $reqPath = (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/');
    $pathname = preg_replace('#^/(index|api)\.php#', '', $reqPath) ?: '/';
}

// 首页与 API 文档页面路由
if ($method === 'GET' && ($pathname === '/' || $pathname === '')) {
    $htmlFile = __DIR__ . '/index.html';
    if (!is_file($htmlFile)) {
        $sendJson(404, ['ok' => false, 'error' => '前端文件 index.html 不存在']);
    }
    header('Content-Type: text/html; charset=utf-8');
    readfile($htmlFile);
    exit;
}

if ($method === 'GET' && ($pathname === '/api-docs' || $pathname === '/api-docs.html')) {
    $docsFile = __DIR__ . '/api-docs.html';
    if (!is_file($docsFile)) {
        $sendJson(404, ['ok' => false, 'error' => '文档文件 api-docs.html 不存在']);
    }
    header('Content-Type: text/html; charset=utf-8');
    readfile($docsFile);
    exit;
}

// 鉴权校验（若 config.php 中设置了 api_key）
$apiKey = (string) ($config['api_key'] ?? '');
if ($apiKey !== '' && str_starts_with($pathname, '/api/')) {
    $headerKey = (string) ($_SERVER['HTTP_X_API_KEY'] ?? '');
    $authHeader = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''));
    $bearer = str_starts_with($authHeader, 'Bearer ') ? trim(substr($authHeader, 7)) : '';
    $provided = $headerKey !== '' ? $headerKey : $bearer;

    if ($provided === '' || !hash_equals($apiKey, $provided)) {
        $sendJson(401, ['ok' => false, 'error' => '未授权访问，请提供有效的 X-API-Key 或 Bearer Token']);
    }
}

$readBody = static function (): array {
    $raw = file_get_contents('php://input');
    if ($raw === false) {
        return [];
    }
    if (strlen($raw) > 1024 * 1024) {
        throw new InvalidArgumentException('请求体过大 (超过 1MB)', 413);
    }
    $trimmed = trim($raw);
    if ($trimmed === '') {
        return !empty($_POST) ? $_POST : [];
    }
    $decoded = json_decode($trimmed, true);
    if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
        if (!empty($_POST)) {
            return $_POST;
        }
        throw new InvalidArgumentException('请求体不是有效的 JSON 格式', 400);
    }
    return $decoded;
};

$maskSecret = static function (string $secret): string {
    $len = strlen($secret);
    return $len > 10 ? (substr($secret, 0, 6) . '••••' . substr($secret, -4)) : $secret;
};

$normalizeGenerateInput = static function (array $input): array {
    $rawSecret = trim((string) ($input['uri'] ?? ($input['secret'] ?? '')));
    if ($rawSecret === '') {
        throw new InvalidArgumentException('缺少 secret 或 uri 参数', 400);
    }

    if (stripos($rawSecret, 'otpauth://') === 0) {
        $parsed = OtpEngine::parseOtpAuthURI($rawSecret);
        if ($parsed === null) {
            throw new InvalidArgumentException('无法解析该 otpauth:// 链接', 400);
        }
        return [
            'secret' => $parsed['secret'],
            'type' => $parsed['type'],
            'encoding' => $parsed['encoding'],
            'algorithm' => $parsed['algorithm'],
            'digits' => $parsed['digits'],
            'period' => $parsed['period'],
            'counter' => $parsed['counter'],
            'issuer' => array_key_exists('issuer', $input) ? trim((string) $input['issuer']) : $parsed['issuer'],
            'account' => array_key_exists('account', $input) ? trim((string) $input['account']) : $parsed['account'],
            'timestampMs' => array_key_exists('timestampMs', $input) ? (float) $input['timestampMs'] : (microtime(true) * 1000.0),
        ];
    }

    return [
        'secret' => $rawSecret,
        'type' => (string) ($input['type'] ?? 'totp'),
        'encoding' => (string) ($input['encoding'] ?? 'auto'),
        'algorithm' => (string) ($input['algorithm'] ?? 'SHA-1'),
        'digits' => array_key_exists('digits', $input) ? (int) $input['digits'] : 6,
        'period' => array_key_exists('period', $input) ? (int) $input['period'] : 30,
        'counter' => array_key_exists('counter', $input) ? (int) $input['counter'] : 0,
        'issuer' => array_key_exists('issuer', $input) ? trim((string) $input['issuer']) : OtpEngine::getCurrentDateStr(),
        'account' => array_key_exists('account', $input) ? trim((string) $input['account']) : '',
        'timestampMs' => array_key_exists('timestampMs', $input) ? (float) $input['timestampMs'] : (microtime(true) * 1000.0),
    ];
};

$buildAutoLabel = static function (array $cfg): string {
    $cleanPrefix = strtoupper(substr((string) preg_replace('/[\s\-]+/', '', (string) ($cfg['secret'] ?? '')), 0, 6));
    $parts = array_filter([(string) ($cfg['issuer'] ?? ''), (string) ($cfg['account'] ?? '')], static fn(string $v): bool => $v !== '');
    if ($parts) {
        return implode(' · ', $parts);
    }
    return (($cfg['type'] ?? 'totp') === 'steam' ? 'Steam · ' : '密钥 · ') . $cleanPrefix;
};

$serializeSavedItem = static function (array $item, bool $includeCode = true, bool $reveal = false, ?float $timestampMs = null) use ($maskSecret): array {
    $base = [
        'id' => $item['id'],
        'label' => $item['label'],
        'type' => $item['type'] ?? 'totp',
        'encoding' => $item['encoding'] ?? 'auto',
        'algorithm' => $item['algorithm'] ?? 'SHA-1',
        'digits' => (int) ($item['digits'] ?? 6),
        'period' => (int) ($item['period'] ?? 30),
        'counter' => (int) ($item['counter'] ?? 0),
        'issuer' => $item['issuer'] ?? '',
        'account' => $item['account'] ?? '',
        'maskedSecret' => $maskSecret((string) ($item['secret'] ?? '')),
        'createdAt' => $item['createdAt'] ?? null,
        'updatedAt' => $item['updatedAt'] ?? null,
    ];
    if ($reveal) {
        $base['secret'] = $item['secret'] ?? '';
    }
    if ($includeCode) {
        try {
            $res = OtpEngine::generateCode([
                'secret' => (string) ($item['secret'] ?? ''),
                'type' => $base['type'],
                'encoding' => $base['encoding'],
                'algorithm' => $base['algorithm'],
                'digits' => $base['digits'],
                'period' => $base['period'],
                'counter' => $base['counter'],
                'timestampMs' => $timestampMs ?? (microtime(true) * 1000.0),
            ]);
            $base['code'] = $res['code'];
        } catch (Throwable $e) {
            $base['codeError'] = $e->getMessage();
        }
    }
    return $base;
};

$store = new SecretStore((string) $config['data_file']);

try {
    // 1. GET /api/health
    if ($method === 'GET' && $pathname === '/api/health') {
        $sendJson(200, [
            'ok' => true,
            'service' => '2FA.LOCAL PHP API',
            'phpVersion' => PHP_VERSION,
            'timestampMs' => (int) round(microtime(true) * 1000),
            'date' => OtpEngine::getCurrentDateStr(),
        ]);
    }

    // 2. GET/POST /api/otp/generate
    if ($pathname === '/api/otp/generate' && ($method === 'GET' || $method === 'POST')) {
        $payload = $method === 'GET' ? $_GET : $readBody();
        $cfg = $normalizeGenerateInput($payload);
        $generated = OtpEngine::generateCode($cfg);

        $otpauthUri = OtpEngine::buildOtpAuthURI([
            'secretBytes' => $generated['bytes'],
            'type' => $generated['type'],
            'issuer' => $cfg['issuer'],
            'account' => $cfg['account'],
            'algorithm' => $generated['algorithm'],
            'digits' => $generated['digits'],
            'period' => $cfg['period'],
            'counter' => $cfg['counter'],
        ]);

        $response = [
            'ok' => true,
            'code' => $generated['code'],
            'nextCode' => $generated['nextCode'],
            'remainingSeconds' => $generated['remainingSeconds'],
            'period' => $generated['period'],
            'step' => $generated['step'],
            'type' => $generated['type'],
            'algorithm' => $generated['algorithm'],
            'digits' => $generated['digits'],
            'detectedEncoding' => $generated['detectedEncoding'],
            'fingerprint' => $generated['fingerprint'],
            'issuer' => $cfg['issuer'],
            'account' => $cfg['account'],
            'otpauthUri' => $otpauthUri,
        ];

        $autoSave = ($payload['autoSave'] ?? false) === true || ($payload['autoSave'] ?? '') === 'true' || ($payload['autoSave'] ?? '') === '1';
        if ($autoSave) {
            $customLabel = trim((string) ($payload['label'] ?? ''));
            $saved = $store->upsertSecret([
                'label' => $customLabel !== '' ? $customLabel : $buildAutoLabel($cfg),
                'preferNewLabel' => ($customLabel !== '' || $cfg['issuer'] !== '' || $cfg['account'] !== ''),
                'customLabel' => ($customLabel !== ''),
                'fingerprint' => $generated['fingerprint'],
                'secret' => $cfg['secret'],
                'type' => $generated['type'],
                'encoding' => $cfg['encoding'],
                'algorithm' => $generated['algorithm'],
                'digits' => $generated['digits'],
                'period' => $cfg['period'],
                'counter' => $cfg['counter'],
                'issuer' => $cfg['issuer'],
                'account' => $cfg['account'],
            ]);
            $response['saved'] = [
                'action' => $saved['action'],
                'id' => $saved['item']['id'],
                'label' => $saved['item']['label'],
            ];
        }

        $sendJson(200, $response);
    }

    // 3. POST /api/otp/parse
    if ($method === 'POST' && $pathname === '/api/otp/parse') {
        $body = $readBody();
        $raw = trim((string) ($body['input'] ?? ($body['uri'] ?? ($body['secret'] ?? ''))));
        if ($raw === '') {
            $sendJson(400, ['ok' => false, 'error' => '缺少 input 参数']);
        }
        if (stripos($raw, 'otpauth://') === 0) {
            $parsed = OtpEngine::parseOtpAuthURI($raw);
            if ($parsed === null) {
                $sendJson(400, ['ok' => false, 'error' => '无效的 otpauth:// 链接']);
            }
            $sendJson(200, ['ok' => true, 'format' => 'otpauth', 'parsed' => $parsed]);
        }
        $decoded = OtpEngine::decodeSecret($raw, (string) ($body['encoding'] ?? 'auto'), (string) ($body['type'] ?? 'totp'));
        $sendJson(200, [
            'ok' => true,
            'format' => 'raw',
            'detectedEncoding' => $decoded['detectedEncoding'],
            'fingerprint' => bin2hex($decoded['bytes']),
            'byteLength' => strlen($decoded['bytes']),
        ]);
    }

    // 4. POST /api/otp/batch
    if ($method === 'POST' && $pathname === '/api/otp/batch') {
        $body = $readBody();
        $timestampMs = array_key_exists('timestampMs', $body) ? (float) $body['timestampMs'] : (microtime(true) * 1000.0);

        if (isset($body['text']) && is_string($body['text'])) {
            $entries = OtpEngine::parseBatchLines($body['text']);
        } elseif (isset($body['items']) && is_array($body['items'])) {
            $entries = [];
            foreach ($body['items'] as $idx => $item) {
                if (!is_array($item)) {
                    continue;
                }
                $entries[] = [
                    'index' => (int) $idx,
                    'label' => (string) (($item['label'] ?? '') !== '' ? $item['label'] : ('密钥 #' . ((int) $idx + 1))),
                    'hasCustomLabel' => !empty($item['label']),
                    'secret' => (string) ($item['secret'] ?? ($item['uri'] ?? '')),
                    'type' => (string) ($item['type'] ?? 'totp'),
                    'encoding' => (string) ($item['encoding'] ?? 'auto'),
                    'algorithm' => (string) ($item['algorithm'] ?? 'SHA-1'),
                    'digits' => (int) ($item['digits'] ?? 6),
                    'period' => (int) ($item['period'] ?? 30),
                    'counter' => (int) ($item['counter'] ?? 0),
                    'issuer' => array_key_exists('issuer', $item) ? (string) $item['issuer'] : OtpEngine::getCurrentDateStr(),
                    'account' => (string) ($item['account'] ?? ''),
                ];
            }
        } else {
            $sendJson(400, ['ok' => false, 'error' => '请提供 text（多行文本）或 items（数组）']);
        }

        $autoSave = !empty($body['autoSave']);
        $results = [];
        $successCount = 0;

        foreach ($entries as $entry) {
            if (!empty($entry['error'])) {
                $results[] = [
                    'index' => $entry['index'],
                    'label' => $entry['label'],
                    'ok' => false,
                    'error' => $entry['error'],
                ];
                continue;
            }
            try {
                $normalized = stripos((string) $entry['secret'], 'otpauth://') === 0
                    ? $normalizeGenerateInput(['uri' => $entry['secret']])
                    : $entry;
                $normalized['timestampMs'] = $timestampMs;
                $resOtp = OtpEngine::generateCode($normalized);

                if ($autoSave) {
                    $store->upsertSecret([
                        'label' => $entry['label'],
                        'preferNewLabel' => !empty($entry['hasCustomLabel']),
                        'customLabel' => !empty($entry['hasCustomLabel']),
                        'fingerprint' => $resOtp['fingerprint'],
                        'secret' => $normalized['secret'],
                        'type' => $resOtp['type'],
                        'encoding' => $normalized['encoding'],
                        'algorithm' => $resOtp['algorithm'],
                        'digits' => $resOtp['digits'],
                        'period' => $normalized['period'] ?? 30,
                        'counter' => $normalized['counter'] ?? 0,
                        'issuer' => $normalized['issuer'] ?? '',
                        'account' => $normalized['account'] ?? '',
                    ]);
                }

                $successCount++;
                $results[] = [
                    'index' => $entry['index'],
                    'label' => $entry['label'],
                    'ok' => true,
                    'code' => $resOtp['code'],
                    'nextCode' => $resOtp['nextCode'],
                    'remainingSeconds' => $resOtp['remainingSeconds'],
                    'period' => $resOtp['period'],
                    'type' => $resOtp['type'],
                    'algorithm' => $resOtp['algorithm'],
                    'digits' => $resOtp['digits'],
                    'detectedEncoding' => $resOtp['detectedEncoding'],
                    'fingerprint' => $resOtp['fingerprint'],
                ];
            } catch (Throwable $e) {
                $results[] = [
                    'index' => $entry['index'],
                    'label' => $entry['label'],
                    'ok' => false,
                    'error' => $e->getMessage(),
                ];
            }
        }

        $sendJson(200, [
            'ok' => true,
            'count' => count($results),
            'successCount' => $successCount,
            'items' => $results,
        ]);
    }

    // 5. GET/POST /api/qr
    if ($pathname === '/api/qr' && ($method === 'GET' || $method === 'POST')) {
        $payload = $method === 'GET' ? $_GET : $readBody();
        $cfg = $normalizeGenerateInput($payload);
        $decoded = OtpEngine::decodeSecret($cfg['secret'], $cfg['encoding'], $cfg['type']);
        $otpauthUri = OtpEngine::buildOtpAuthURI([
            'secretBytes' => $decoded['bytes'],
            'type' => $cfg['type'],
            'issuer' => $cfg['issuer'],
            'account' => $cfg['account'],
            'algorithm' => $cfg['algorithm'],
            'digits' => $cfg['digits'],
            'period' => $cfg['period'],
            'counter' => $cfg['counter'],
        ]);
        $size = min(600, max(100, (int) ($payload['size'] ?? 220)));
        $svg = QrCode::toSvg($otpauthUri, $size);

        if (strtolower((string) ($payload['format'] ?? '')) === 'svg') {
            $sendSvg(200, $svg);
        }
        $sendJson(200, ['ok' => true, 'otpauthUri' => $otpauthUri, 'svg' => $svg]);
    }

    // 6. GET /api/secrets
    if ($method === 'GET' && $pathname === '/api/secrets') {
        $q = strtolower(trim((string) ($_GET['q'] ?? '')));
        $includeCode = ($_GET['includeCodes'] ?? 'true') !== 'false';
        $reveal = ($_GET['reveal'] ?? 'false') === 'true';

        $list = $store->loadSecrets();
        if ($q !== '') {
            $list = array_values(array_filter($list, static function (array $item) use ($q): bool {
                $hay = strtolower(
                    ($item['label'] ?? '') . ' ' .
                    ($item['issuer'] ?? '') . ' ' .
                    ($item['account'] ?? '') . ' ' .
                    ($item['type'] ?? '')
                );
                return str_contains($hay, $q);
            }));
        }

        $nowMs = microtime(true) * 1000.0;
        $items = array_map(
            static fn(array $item): array => $serializeSavedItem($item, $includeCode, $reveal, $nowMs),
            $list
        );
        $sendJson(200, ['ok' => true, 'count' => count($items), 'items' => $items]);
    }

    // 7. POST /api/secrets
    if ($method === 'POST' && $pathname === '/api/secrets') {
        $body = $readBody();
        $cfg = $normalizeGenerateInput($body);
        $resOtp = OtpEngine::generateCode($cfg);
        $customLabel = trim((string) ($body['label'] ?? ''));

        $saved = $store->upsertSecret([
            'label' => $customLabel !== '' ? $customLabel : $buildAutoLabel($cfg),
            'preferNewLabel' => ($customLabel !== '' || $cfg['issuer'] !== '' || $cfg['account'] !== ''),
            'customLabel' => ($customLabel !== ''),
            'fingerprint' => $resOtp['fingerprint'],
            'secret' => $cfg['secret'],
            'type' => $resOtp['type'],
            'encoding' => $cfg['encoding'],
            'algorithm' => $resOtp['algorithm'],
            'digits' => $resOtp['digits'],
            'period' => $cfg['period'],
            'counter' => $cfg['counter'],
            'issuer' => $cfg['issuer'],
            'account' => $cfg['account'],
        ]);

        $sendJson($saved['action'] === 'added' ? 201 : 200, [
            'ok' => true,
            'action' => $saved['action'],
            'item' => $serializeSavedItem($saved['item'], true),
        ]);
    }

    // 8. DELETE /api/secrets?confirm=true
    if ($method === 'DELETE' && $pathname === '/api/secrets') {
        if (($_GET['confirm'] ?? '') !== 'true') {
            $sendJson(400, ['ok' => false, 'error' => '清空全部密钥需要传参 ?confirm=true 确认']);
        }
        $store->clearAll();
        $sendJson(200, ['ok' => true, 'cleared' => true]);
    }

    // 9. /api/secrets/:id(/code|/next)
    if (preg_match('#^/api/secrets/([^/]+)(?:/(code|next))?$#', $pathname, $m)) {
        $id = rawurldecode($m[1]);
        $subAction = $m[2] ?? '';

        if ($method === 'GET' && $subAction === 'code') {
            $item = $store->getById($id);
            if ($item === null) {
                $sendJson(404, ['ok' => false, 'error' => '密钥不存在']);
            }
            $resOtp = OtpEngine::generateCode([
                'secret' => (string) $item['secret'],
                'type' => (string) ($item['type'] ?? 'totp'),
                'encoding' => (string) ($item['encoding'] ?? 'auto'),
                'algorithm' => (string) ($item['algorithm'] ?? 'SHA-1'),
                'digits' => (int) ($item['digits'] ?? 6),
                'period' => (int) ($item['period'] ?? 30),
                'counter' => (int) ($item['counter'] ?? 0),
            ]);
            $sendJson(200, [
                'ok' => true,
                'id' => $item['id'],
                'label' => $item['label'],
                'code' => $resOtp['code'],
                'nextCode' => $resOtp['nextCode'],
                'remainingSeconds' => $resOtp['remainingSeconds'],
                'period' => $resOtp['period'],
                'step' => $resOtp['step'],
            ]);
        }

        if ($method === 'POST' && $subAction === 'next') {
            $item = $store->getById($id);
            if ($item === null) {
                $sendJson(404, ['ok' => false, 'error' => '密钥不存在']);
            }
            if (($item['type'] ?? '') !== 'hotp') {
                $sendJson(400, ['ok' => false, 'error' => '仅 HOTP 类型支持递增计数器']);
            }
            $updated = $store->updateById($id, ['counter' => ((int) ($item['counter'] ?? 0)) + 1]);
            $sendJson(200, ['ok' => true, 'item' => $serializeSavedItem($updated, true)]);
        }

        if ($subAction === '' && $method === 'PATCH') {
            $body = $readBody();
            $updated = $store->updateById($id, $body);
            if ($updated === null) {
                $sendJson(404, ['ok' => false, 'error' => '密钥不存在']);
            }
            $sendJson(200, ['ok' => true, 'item' => $serializeSavedItem($updated, true)]);
        }

        if ($subAction === '' && $method === 'DELETE') {
            $removed = $store->removeById($id);
            if ($removed === null) {
                $sendJson(404, ['ok' => false, 'error' => '密钥不存在']);
            }
            $sendJson(200, ['ok' => true, 'deletedId' => $removed['id']]);
        }
    }

    $sendJson(404, ['ok' => false, 'error' => '接口不存在']);
} catch (Throwable $e) {
    $code = (int) $e->getCode();
    $status = ($code >= 400 && $code < 600) ? $code : 400;
    $sendJson($status, ['ok' => false, 'error' => $e->getMessage() ?: '服务器内部错误']);
}
