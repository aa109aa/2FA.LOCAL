<?php
declare(strict_types=1);

final class OtpEngine
{
    public const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    public const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

    public static function getCurrentDateStr(): string
    {
        return date('Y-m-d');
    }

    public static function decodeBase32(string $input): string
    {
        $cleaned = preg_replace('/[\s\-]+/', '', $input);
        $cleaned = strtoupper((string) $cleaned);
        $cleaned = rtrim($cleaned, '=');

        if ($cleaned === '') {
            throw new InvalidArgumentException('密钥不能为空');
        }

        $bits = 0;
        $value = 0;
        $output = '';
        $len = strlen($cleaned);

        for ($i = 0; $i < $len; $i++) {
            $ch = $cleaned[$i];
            $idx = strpos(self::BASE32_ALPHABET, $ch);
            if ($idx === false) {
                throw new InvalidArgumentException('包含无效的 Base32 字符 "' . $ch . '"');
            }
            $value = ($value << 5) | $idx;
            $bits += 5;
            if ($bits >= 8) {
                $output .= chr(($value >> ($bits - 8)) & 0xff);
                $bits -= 8;
            }
        }

        if ($output === '') {
            throw new InvalidArgumentException('Base32 密钥长度过短');
        }

        return $output;
    }

    public static function encodeBase32(string $bytes): string
    {
        $bits = 0;
        $value = 0;
        $output = '';
        $len = strlen($bytes);

        for ($i = 0; $i < $len; $i++) {
            $value = ($value << 8) | ord($bytes[$i]);
            $bits += 8;
            while ($bits >= 5) {
                $output .= self::BASE32_ALPHABET[($value >> ($bits - 5)) & 31];
                $bits -= 5;
            }
        }

        if ($bits > 0) {
            $output .= self::BASE32_ALPHABET[($value << (5 - $bits)) & 31];
        }

        return $output;
    }

    public static function decodeBase64(string $input): string
    {
        $cleaned = preg_replace('/\s+/', '', $input);
        $cleaned = strtr((string) $cleaned, '-_', '+/');
        if ($cleaned === '') {
            throw new InvalidArgumentException('密钥不能为空');
        }
        $mod = strlen($cleaned) % 4;
        if ($mod !== 0) {
            $cleaned .= str_repeat('=', 4 - $mod);
        }
        if (!preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $cleaned)) {
            throw new InvalidArgumentException('无效的 Base64 格式密钥');
        }
        $raw = base64_decode($cleaned, true);
        if ($raw === false || $raw === '') {
            throw new InvalidArgumentException('无效的 Base64 格式密钥');
        }
        return $raw;
    }

    public static function decodeHex(string $input): string
    {
        $cleaned = preg_replace('/[\s\-]+/', '', $input);
        $cleaned = preg_replace('/^0x/i', '', (string) $cleaned);
        if ($cleaned === '' || (strlen($cleaned) % 2) !== 0 || !preg_match('/^[0-9a-fA-F]+$/', $cleaned)) {
            throw new InvalidArgumentException('无效的十六进制 (Hex) 格式密钥');
        }
        $raw = hex2bin($cleaned);
        if ($raw === false || $raw === '') {
            throw new InvalidArgumentException('无效的十六进制 (Hex) 格式密钥');
        }
        return $raw;
    }

    /**
     * @return array{bytes: string, detectedEncoding: string}
     */
    public static function decodeSecret(string $secret, string $encoding = 'auto', string $type = 'totp'): array
    {
        $raw = trim($secret);
        if ($raw === '') {
            throw new InvalidArgumentException('请输入 2FA 密钥');
        }

        $enc = strtolower(trim($encoding ?: 'auto'));
        if ($enc === 'base32') {
            return ['bytes' => self::decodeBase32($raw), 'detectedEncoding' => 'base32'];
        }
        if ($enc === 'base64') {
            return ['bytes' => self::decodeBase64($raw), 'detectedEncoding' => 'base64'];
        }
        if ($enc === 'hex') {
            return ['bytes' => self::decodeHex($raw), 'detectedEncoding' => 'hex'];
        }

        $noSpace = (string) preg_replace('/\s+/', '', $raw);
        $looksLikeSteamB64 = $type === 'steam' && (
            preg_match('/[+\/a-z0189]/', $noSpace) === 1 ||
            (substr($noSpace, -1) === '=' && (strlen($noSpace) % 4) === 0)
        );

        if ($looksLikeSteamB64) {
            try {
                return ['bytes' => self::decodeBase64($noSpace), 'detectedEncoding' => 'base64'];
            } catch (Throwable $e) {
                // 继续尝试其他格式
            }
        }

        $b32Candidate = rtrim(strtoupper((string) preg_replace('/[\s\-]+/', '', $raw)), '=');
        if (strlen($b32Candidate) >= 6 && preg_match('/^[A-Z2-7]+$/', $b32Candidate)) {
            return ['bytes' => self::decodeBase32($raw), 'detectedEncoding' => 'base32'];
        }

        $hexCandidate = (string) preg_replace('/^0x/i', '', (string) preg_replace('/[\s\-]+/', '', $raw));
        if (strlen($hexCandidate) >= 16 && (strlen($hexCandidate) % 2) === 0 && preg_match('/^[0-9a-fA-F]+$/', $hexCandidate)) {
            return ['bytes' => self::decodeHex($raw), 'detectedEncoding' => 'hex'];
        }

        if (strlen($noSpace) >= 8 && preg_match('/^[A-Za-z0-9+\/=_-]+$/', $noSpace)) {
            return ['bytes' => self::decodeBase64($noSpace), 'detectedEncoding' => 'base64'];
        }

        throw new InvalidArgumentException('无法识别的密钥格式，请检查密钥是否完整或指定编码格式');
    }

    /**
     * @return array{label: string, phpAlgo: string}
     */
    public static function normalizeAlgorithm(?string $algorithm): array
    {
        $raw = strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', (string) ($algorithm ?: 'SHA-1')));
        if ($raw === 'SHA256') {
            return ['label' => 'SHA-256', 'phpAlgo' => 'sha256'];
        }
        if ($raw === 'SHA512') {
            return ['label' => 'SHA-512', 'phpAlgo' => 'sha512'];
        }
        return ['label' => 'SHA-1', 'phpAlgo' => 'sha1'];
    }

    public static function computeStepCode(string $secretBytes, int $step, string $type, string $algorithm, int $digits): string
    {
        $algoInfo = self::normalizeAlgorithm($algorithm);
        $stepSafe = max(0, $step);
        $high = ($stepSafe >> 32) & 0xffffffff;
        $low = $stepSafe & 0xffffffff;
        $counterBytes = pack('NN', $high, $low);

        $hmac = hash_hmac($algoInfo['phpAlgo'], $counterBytes, $secretBytes, true);
        $offset = ord($hmac[strlen($hmac) - 1]) & 0x0f;

        $codeInt =
            ((ord($hmac[$offset]) & 0x7f) << 24) |
            ((ord($hmac[$offset + 1]) & 0xff) << 16) |
            ((ord($hmac[$offset + 2]) & 0xff) << 8) |
            (ord($hmac[$offset + 3]) & 0xff);

        if ($type === 'steam') {
            $code = '';
            $len = strlen(self::STEAM_ALPHABET);
            for ($i = 0; $i < 5; $i++) {
                $code .= self::STEAM_ALPHABET[$codeInt % $len];
                $codeInt = intdiv($codeInt, $len);
            }
            return $code;
        }

        $numDigits = min(8, max(6, $digits));
        $mod = (int) pow(10, $numDigits);
        return str_pad((string) ($codeInt % $mod), $numDigits, '0', STR_PAD_LEFT);
    }

    /**
     * @param array<string, mixed> $opts
     * @return array<string, mixed>
     */
    public static function generateCode(array $opts): array
    {
        $type = strtolower(trim((string) ($opts['type'] ?? 'totp')));
        if (!in_array($type, ['totp', 'steam', 'hotp'], true)) {
            throw new InvalidArgumentException('不支持的 2FA 类型: ' . $type);
        }

        $secret = (string) ($opts['secret'] ?? '');
        $encoding = (string) ($opts['encoding'] ?? 'auto');
        $decoded = self::decodeSecret($secret, $encoding, $type);
        $bytes = $decoded['bytes'];

        $effectivePeriod = $type === 'steam' ? 30 : max(5, (int) ($opts['period'] ?? 30));
        $effectiveAlgo = $type === 'steam' ? 'SHA-1' : self::normalizeAlgorithm((string) ($opts['algorithm'] ?? 'SHA-1'))['label'];
        $effectiveDigits = $type === 'steam' ? 5 : min(8, max(6, (int) ($opts['digits'] ?? 6)));

        $timestampMs = isset($opts['timestampMs']) ? (float) $opts['timestampMs'] : (microtime(true) * 1000.0);
        $timestampSec = (int) floor($timestampMs / 1000.0);

        $step = $type === 'hotp'
            ? max(0, (int) ($opts['counter'] ?? 0))
            : (int) floor($timestampSec / $effectivePeriod);

        $code = self::computeStepCode($bytes, $step, $type, $effectiveAlgo, $effectiveDigits);
        $nextCode = self::computeStepCode($bytes, $step + 1, $type, $effectiveAlgo, $effectiveDigits);
        $remainingSeconds = $type === 'hotp'
            ? null
            : ($effectivePeriod - ($timestampSec % $effectivePeriod));

        return [
            'code' => $code,
            'nextCode' => $nextCode,
            'remainingSeconds' => $remainingSeconds,
            'period' => $type === 'hotp' ? null : $effectivePeriod,
            'step' => $step,
            'type' => $type,
            'algorithm' => $effectiveAlgo,
            'digits' => $effectiveDigits,
            'detectedEncoding' => $decoded['detectedEncoding'],
            'bytes' => $bytes,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function parseOtpAuthURI(string $uriStr): ?array
    {
        $trimmed = trim($uriStr);
        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            return null;
        }
        if (strtolower((string) ($parts['scheme'] ?? '')) !== 'otpauth') {
            return null;
        }
        $hostType = strtolower((string) ($parts['host'] ?? ''));
        if ($hostType !== 'totp' && $hostType !== 'hotp') {
            return null;
        }

        $params = [];
        if (isset($parts['query'])) {
            parse_str($parts['query'], $params);
        }

        $secret = trim((string) ($params['secret'] ?? ''));
        if ($secret === '') {
            return null;
        }

        $rawLabel = rawurldecode(ltrim((string) ($parts['path'] ?? ''), '/'));
        $issuer = trim((string) ($params['issuer'] ?? ''));
        $account = $rawLabel;

        if (strpos($rawLabel, ':') !== false) {
            $labelParts = explode(':', $rawLabel);
            if ($issuer === '') {
                $issuer = trim($labelParts[0]);
            }
            $account = trim(implode(':', array_slice($labelParts, 1)));
        }

        $encoderParam = strtolower((string) ($params['encoder'] ?? ''));
        $isSteam = ($encoderParam === 'steam') || (strtolower($issuer) === 'steam');
        $type = $isSteam ? 'steam' : $hostType;

        $algorithm = self::normalizeAlgorithm((string) ($params['algorithm'] ?? 'SHA1'))['label'];
        $digits = $isSteam ? 5 : min(8, max(6, (int) ($params['digits'] ?? 6)));
        $period = max(5, (int) ($params['period'] ?? 30));
        $counter = max(0, (int) ($params['counter'] ?? 0));

        return [
            'type' => $type,
            'secret' => $secret,
            'issuer' => $issuer !== '' ? $issuer : self::getCurrentDateStr(),
            'account' => $account,
            'algorithm' => $algorithm,
            'digits' => $digits,
            'period' => $period,
            'counter' => $counter,
            'encoding' => 'auto',
        ];
    }

    /**
     * @param array<string, mixed> $cfg
     */
    public static function buildOtpAuthURI(array $cfg): string
    {
        $base32Secret = self::encodeBase32((string) $cfg['secretBytes']);
        $type = (string) ($cfg['type'] ?? 'totp');
        $schemeType = $type === 'hotp' ? 'hotp' : 'totp';
        $cleanIssuer = trim((string) (($cfg['issuer'] ?? '') !== '' ? $cfg['issuer'] : ($type === 'steam' ? 'Steam' : self::getCurrentDateStr())));
        $cleanAccount = trim((string) (($cfg['account'] ?? '') !== '' ? $cfg['account'] : 'Account'));
        $label = rawurlencode($cleanIssuer) . ':' . rawurlencode($cleanAccount);

        $params = ['secret' => $base32Secret];
        if ($cleanIssuer !== '') {
            $params['issuer'] = $cleanIssuer;
        }

        if ($type === 'steam') {
            $params['encoder'] = 'steam';
            $params['digits'] = '5';
            $params['period'] = '30';
        } else {
            $algoParam = str_replace('-', '', self::normalizeAlgorithm((string) ($cfg['algorithm'] ?? 'SHA-1'))['label']);
            if ($algoParam !== 'SHA1') {
                $params['algorithm'] = $algoParam;
            }
            $digits = (int) ($cfg['digits'] ?? 6);
            if ($digits !== 6) {
                $params['digits'] = (string) $digits;
            }
            if ($schemeType === 'totp') {
                $period = (int) ($cfg['period'] ?? 30);
                if ($period !== 30) {
                    $params['period'] = (string) $period;
                }
            } else {
                $params['counter'] = (string) ((int) ($cfg['counter'] ?? 0));
            }
        }

        return 'otpauth://' . $schemeType . '/' . $label . '?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function parseBatchLines(string $text): array
    {
        $rawLines = preg_split('/\r?\n/', $text) ?: [];
        $lines = [];
        foreach ($rawLines as $l) {
            $t = trim($l);
            if ($t !== '') {
                $lines[] = $t;
            }
        }

        $entries = [];
        foreach ($lines as $idx => $line) {
            if (stripos($line, 'otpauth://') === 0) {
                $parsed = self::parseOtpAuthURI($line);
                if ($parsed !== null) {
                    $labelParts = array_filter([$parsed['issuer'], $parsed['account']], static fn($v) => $v !== '');
                    $label = $labelParts ? implode(' · ', $labelParts) : ('账号 #' . ($idx + 1));
                    $entries[] = array_merge(['index' => $idx, 'label' => $label, 'hasCustomLabel' => true], $parsed);
                } else {
                    $entries[] = ['index' => $idx, 'label' => '第 ' . ($idx + 1) . ' 行', 'error' => '无效的 otpauth:// 链接'];
                }
                continue;
            }

            $label = '密钥 #' . ($idx + 1);
            $hasCustomLabel = false;
            $secret = $line;

            if (preg_match('/^([^|：:]+)[|：:](.+)$/u', $line, $m)) {
                $candLabel = trim($m[1]);
                if ($candLabel !== '') {
                    $label = $candLabel;
                }
                $secret = trim($m[2]);
                $hasCustomLabel = true;
            }

            $looksSteam = (stripos($label, 'steam') !== false)
                || (preg_match('/^[A-Za-z0-9+\/]{27}=$/', $secret) === 1 && preg_match('/[+\/a-z]/', $secret) === 1);

            $entries[] = [
                'index' => $idx,
                'label' => $label,
                'hasCustomLabel' => $hasCustomLabel,
                'secret' => $secret,
                'type' => $looksSteam ? 'steam' : 'totp',
                'encoding' => 'auto',
                'algorithm' => 'SHA-1',
                'digits' => $looksSteam ? 5 : 6,
                'period' => 30,
                'counter' => 0,
                'issuer' => self::getCurrentDateStr(),
                'account' => '',
            ];
        }

        return $entries;
    }
}
