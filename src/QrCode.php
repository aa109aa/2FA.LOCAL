<?php
declare(strict_types=1);

/**
 * 纯 PHP 8.2 零依赖二维码 SVG 生成器（Byte 模式，ECC Level L，支持版本 1..12）
 */
final class QrCode
{
    private const VERSION_SPECS_L = [
        1  => [19,  7,  1, 19,  0, 0,  []],
        2  => [34,  10, 1, 34,  0, 0,  [6, 18]],
        3  => [55,  15, 1, 55,  0, 0,  [6, 22]],
        4  => [80,  20, 1, 80,  0, 0,  [6, 26]],
        5  => [108, 26, 1, 108, 0, 0,  [6, 30]],
        6  => [136, 18, 2, 68,  0, 0,  [6, 34]],
        7  => [156, 20, 2, 78,  0, 0,  [6, 22, 38]],
        8  => [194, 24, 2, 97,  0, 0,  [6, 24, 42]],
        9  => [232, 30, 2, 116, 0, 0,  [6, 26, 46]],
        10 => [274, 18, 2, 68,  2, 69, [6, 28, 50]],
        11 => [324, 20, 4, 81,  0, 0,  [6, 30, 54]],
        12 => [370, 24, 2, 92,  2, 93, [6, 32, 58]],
    ];

    /** @var array<int, int>|null */
    private static ?array $gfExp = null;

    /** @var array<int, int>|null */
    private static ?array $gfLog = null;

    private static function initGF(): void
    {
        if (self::$gfExp !== null) {
            return;
        }
        $exp = array_fill(0, 512, 0);
        $log = array_fill(0, 256, 0);
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            $exp[$i] = $x;
            $log[$x] = $i;
            $x <<= 1;
            if (($x & 0x100) !== 0) {
                $x ^= 0x11d;
            }
        }
        for ($i = 255; $i < 512; $i++) {
            $exp[$i] = $exp[$i - 255];
        }
        self::$gfExp = $exp;
        self::$gfLog = $log;
    }

    private static function gfMul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) {
            return 0;
        }
        self::initGF();
        return self::$gfExp[self::$gfLog[$a] + self::$gfLog[$b]];
    }

    /**
     * @return array<int, int>
     */
    private static function rsGeneratorPoly(int $ecLen): array
    {
        self::initGF();
        $g = [1];
        for ($i = 0; $i < $ecLen; $i++) {
            $next = array_fill(0, count($g) + 1, 0);
            $factor = self::$gfExp[$i];
            for ($j = 0; $j < count($g); $j++) {
                $next[$j] ^= $g[$j];
                $next[$j + 1] ^= self::gfMul($g[$j], $factor);
            }
            $g = $next;
        }
        return $g;
    }

    /**
     * @param array<int, int> $data
     * @return array<int, int>
     */
    private static function rsEncode(array $data, int $ecLen): array
    {
        $gen = self::rsGeneratorPoly($ecLen);
        $dataLen = count($data);
        $res = array_merge($data, array_fill(0, $ecLen, 0));
        $genLen = count($gen);

        for ($i = 0; $i < $dataLen; $i++) {
            $coef = $res[$i];
            if ($coef !== 0) {
                for ($j = 0; $j < $genLen; $j++) {
                    $res[$i + $j] ^= self::gfMul($gen[$j], $coef);
                }
            }
        }
        return array_slice($res, $dataLen);
    }

    private static function selectVersion(int $byteLen): int
    {
        for ($v = 1; $v <= 12; $v++) {
            $capBits = self::VERSION_SPECS_L[$v][0] * 8;
            $charCountBits = $v >= 10 ? 16 : 8;
            $neededBits = 4 + $charCountBits + $byteLen * 8;
            if ($neededBits <= $capBits) {
                return $v;
            }
        }
        throw new InvalidArgumentException('QR 内容过长，超过支持长度');
    }

    /**
     * @return array<int, int>
     */
    private static function encodeDataCodewords(string $bytes, int $version): array
    {
        $totalData = self::VERSION_SPECS_L[$version][0];
        $bits = [];
        $pushBits = static function (int $val, int $len) use (&$bits): void {
            for ($i = $len - 1; $i >= 0; $i--) {
                $bits[] = ($val >> $i) & 1;
            }
        };

        $byteLen = strlen($bytes);
        $pushBits(0b0100, 4);
        $pushBits($byteLen, $version >= 10 ? 16 : 8);
        for ($i = 0; $i < $byteLen; $i++) {
            $pushBits(ord($bytes[$i]), 8);
        }

        $maxBits = $totalData * 8;
        for ($i = 0; $i < 4 && count($bits) < $maxBits; $i++) {
            $bits[] = 0;
        }
        while ((count($bits) % 8) !== 0) {
            $bits[] = 0;
        }

        $codewords = [];
        $bitTotal = count($bits);
        for ($i = 0; $i < $bitTotal; $i += 8) {
            $b = 0;
            for ($j = 0; $j < 8; $j++) {
                $b = ($b << 1) | $bits[$i + $j];
            }
            $codewords[] = $b;
        }

        $padToggle = true;
        while (count($codewords) < $totalData) {
            $codewords[] = $padToggle ? 0xec : 0x11;
            $padToggle = !$padToggle;
        }

        return $codewords;
    }

    /**
     * @param array<int, int> $dataCodewords
     * @return array<int, int>
     */
    private static function interleaveBlocks(array $dataCodewords, int $version): array
    {
        [, $ecLen, $g1Blocks, $g1Len, $g2Blocks, $g2Len] = self::VERSION_SPECS_L[$version];
        $dataBlocks = [];
        $ecBlocks = [];
        $offset = 0;

        for ($i = 0; $i < $g1Blocks; $i++) {
            $blk = array_slice($dataCodewords, $offset, $g1Len);
            $offset += $g1Len;
            $dataBlocks[] = $blk;
            $ecBlocks[] = self::rsEncode($blk, $ecLen);
        }
        for ($i = 0; $i < $g2Blocks; $i++) {
            $blk = array_slice($dataCodewords, $offset, $g2Len);
            $offset += $g2Len;
            $dataBlocks[] = $blk;
            $ecBlocks[] = self::rsEncode($blk, $ecLen);
        }

        $out = [];
        $maxDataLen = max($g1Len, $g2Len);
        for ($i = 0; $i < $maxDataLen; $i++) {
            foreach ($dataBlocks as $blk) {
                if ($i < count($blk)) {
                    $out[] = $blk[$i];
                }
            }
        }
        for ($i = 0; $i < $ecLen; $i++) {
            foreach ($ecBlocks as $blk) {
                $out[] = $blk[$i];
            }
        }
        return $out;
    }

    /**
     * @return array{size: int, modules: array<int, array<int, int>>, isFunc: array<int, array<int, int>>}
     */
    private static function createMatrix(int $version): array
    {
        $size = $version * 4 + 17;
        $modules = array_fill(0, $size, array_fill(0, $size, 0));
        $isFunc = array_fill(0, $size, array_fill(0, $size, 0));

        $setFunc = static function (int $r, int $c, bool $dark) use ($size, &$modules, &$isFunc): void {
            if ($r < 0 || $r >= $size || $c < 0 || $c >= $size) {
                return;
            }
            $modules[$r][$c] = $dark ? 1 : 0;
            $isFunc[$r][$c] = 1;
        };

        $drawFinder = static function (int $top, int $left) use ($size, $setFunc): void {
            for ($dr = -1; $dr <= 7; $dr++) {
                for ($dc = -1; $dc <= 7; $dc++) {
                    $r = $top + $dr;
                    $c = $left + $dc;
                    if ($r < 0 || $r >= $size || $c < 0 || $c >= $size) {
                        continue;
                    }
                    $dark = $dr >= 0 && $dr <= 6 && $dc >= 0 && $dc <= 6 && (
                        $dr === 0 || $dr === 6 || $dc === 0 || $dc === 6 ||
                        ($dr >= 2 && $dr <= 4 && $dc >= 2 && $dc <= 4)
                    );
                    $setFunc($r, $c, $dark);
                }
            }
        };

        $drawFinder(0, 0);
        $drawFinder(0, $size - 7);
        $drawFinder($size - 7, 0);

        for ($i = 8; $i < $size - 8; $i++) {
            $dark = ($i % 2) === 0;
            $setFunc(6, $i, $dark);
            $setFunc($i, 6, $dark);
        }

        $centers = self::VERSION_SPECS_L[$version][6];
        foreach ($centers as $cr) {
            foreach ($centers as $cc) {
                if ($isFunc[$cr][$cc] === 1) {
                    continue;
                }
                for ($dr = -2; $dr <= 2; $dr++) {
                    for ($dc = -2; $dc <= 2; $dc++) {
                        $dark = abs($dr) === 2 || abs($dc) === 2 || ($dr === 0 && $dc === 0);
                        $setFunc($cr + $dr, $cc + $dc, $dark);
                    }
                }
            }
        }

        for ($i = 0; $i < 9; $i++) {
            if ($i !== 6) {
                $setFunc(8, $i, false);
                $setFunc($i, 8, false);
            }
        }
        for ($i = 0; $i < 8; $i++) {
            $setFunc(8, $size - 1 - $i, false);
            $setFunc($size - 1 - $i, 8, false);
        }
        $setFunc($size - 8, 8, true);

        if ($version >= 7) {
            $rem = $version;
            for ($i = 0; $i < 12; $i++) {
                $rem = ($rem << 1) ^ (($rem >> 11) * 0x1f25);
            }
            $bits = ($version << 12) | $rem;
            for ($i = 0; $i < 18; $i++) {
                $bit = (($bits >> $i) & 1) === 1;
                $a = $size - 11 + ($i % 3);
                $b = intdiv($i, 3);
                $setFunc($a, $b, $bit);
                $setFunc($b, $a, $bit);
            }
        }

        return ['size' => $size, 'modules' => $modules, 'isFunc' => $isFunc];
    }

    /**
     * @param array{size: int, modules: array<int, array<int, int>>, isFunc: array<int, array<int, int>>} $matrix
     * @param array<int, int> $allCodewords
     */
    private static function placeData(array &$matrix, array $allCodewords): void
    {
        $size = $matrix['size'];
        $totalBits = count($allCodewords) * 8;
        $bitIdx = 0;
        $upward = true;

        for ($right = $size - 1; $right >= 1; $right -= 2) {
            if ($right === 6) {
                $right = 5;
            }
            for ($vert = 0; $vert < $size; $vert++) {
                $r = $upward ? ($size - 1 - $vert) : $vert;
                for ($j = 0; $j < 2; $j++) {
                    $c = $right - $j;
                    if ($matrix['isFunc'][$r][$c] === 0) {
                        $dark = 0;
                        if ($bitIdx < $totalBits) {
                            $byte = $allCodewords[$bitIdx >> 3];
                            $dark = ($byte >> (7 - ($bitIdx & 7))) & 1;
                            $bitIdx++;
                        }
                        $matrix['modules'][$r][$c] = $dark;
                    }
                }
            }
            $upward = !$upward;
        }
    }

    /**
     * @param array{size: int, modules: array<int, array<int, int>>, isFunc: array<int, array<int, int>>} $matrix
     */
    private static function applyMaskAndFormat(array &$matrix, int $mask): void
    {
        $size = $matrix['size'];
        for ($r = 0; $r < $size; $r++) {
            for ($c = 0; $c < $size; $c++) {
                if ($matrix['isFunc'][$r][$c] === 1) {
                    continue;
                }
                $invert = match ($mask) {
                    0 => (($r + $c) % 2) === 0,
                    1 => ($r % 2) === 0,
                    2 => ($c % 3) === 0,
                    3 => (($r + $c) % 3) === 0,
                    4 => ((intdiv($r, 2) + intdiv($c, 3)) % 2) === 0,
                    5 => ((($r * $c) % 2) + (($r * $c) % 3)) === 0,
                    6 => (((($r * $c) % 2) + (($r * $c) % 3)) % 2) === 0,
                    7 => (((($r + $c) % 2) + (($r * $c) % 3)) % 2) === 0,
                    default => false,
                };
                if ($invert) {
                    $matrix['modules'][$r][$c] ^= 1;
                }
            }
        }

        $data = (0b01 << 3) | $mask;
        $rem = $data;
        for ($i = 0; $i < 10; $i++) {
            $rem = ($rem << 1) ^ (($rem >> 9) * 0x537);
        }
        $formatBits = (($data << 10) | $rem) ^ 0x5412;

        for ($i = 0; $i <= 5; $i++) {
            $matrix['modules'][8][$i] = ($formatBits >> $i) & 1;
        }
        $matrix['modules'][8][7] = ($formatBits >> 6) & 1;
        $matrix['modules'][8][8] = ($formatBits >> 7) & 1;
        $matrix['modules'][7][8] = ($formatBits >> 8) & 1;
        for ($i = 9; $i < 15; $i++) {
            $matrix['modules'][14 - $i][8] = ($formatBits >> $i) & 1;
        }
        for ($i = 0; $i < 8; $i++) {
            $matrix['modules'][8][$size - 1 - $i] = ($formatBits >> $i) & 1;
        }
        for ($i = 8; $i < 15; $i++) {
            $matrix['modules'][$size - 15 + $i][8] = ($formatBits >> $i) & 1;
        }
    }

    /**
     * @param array<int, array<int, int>> $modules
     */
    private static function penaltyScore(array $modules): int
    {
        $size = count($modules);
        $penalty = 0;

        for ($r = 0; $r < $size; $r++) {
            $runColor = $modules[$r][0];
            $runLen = 1;
            for ($c = 1; $c < $size; $c++) {
                if ($modules[$r][$c] === $runColor) {
                    $runLen++;
                    if ($runLen === 5) {
                        $penalty += 3;
                    } elseif ($runLen > 5) {
                        $penalty += 1;
                    }
                } else {
                    $runColor = $modules[$r][$c];
                    $runLen = 1;
                }
            }
        }

        for ($c = 0; $c < $size; $c++) {
            $runColor = $modules[0][$c];
            $runLen = 1;
            for ($r = 1; $r < $size; $r++) {
                if ($modules[$r][$c] === $runColor) {
                    $runLen++;
                    if ($runLen === 5) {
                        $penalty += 3;
                    } elseif ($runLen > 5) {
                        $penalty += 1;
                    }
                } else {
                    $runColor = $modules[$r][$c];
                    $runLen = 1;
                }
            }
        }

        for ($r = 0; $r < $size - 1; $r++) {
            for ($c = 0; $c < $size - 1; $c++) {
                $v = $modules[$r][$c];
                if ($v === $modules[$r][$c + 1] && $v === $modules[$r + 1][$c] && $v === $modules[$r + 1][$c + 1]) {
                    $penalty += 3;
                }
            }
        }

        return $penalty;
    }

    /**
     * @return array<int, array<int, int>>
     */
    public static function generateMatrix(string $text): array
    {
        $version = self::selectVersion(strlen($text));
        $dataCodewords = self::encodeDataCodewords($text, $version);
        $allCodewords = self::interleaveBlocks($dataCodewords, $version);

        $bestScore = PHP_INT_MAX;
        $bestModules = [];

        for ($mask = 0; $mask < 8; $mask++) {
            $m = self::createMatrix($version);
            self::placeData($m, $allCodewords);
            self::applyMaskAndFormat($m, $mask);
            $score = self::penaltyScore($m['modules']);
            if ($score < $bestScore) {
                $bestScore = $score;
                $bestModules = $m['modules'];
            }
        }

        return $bestModules;
    }

    public static function toSvg(string $text, int $sizePx = 220): string
    {
        $modules = self::generateMatrix($text);
        $n = count($modules);
        $margin = 2;
        $viewSize = $n + $margin * 2;
        $d = '';

        for ($r = 0; $r < $n; $r++) {
            for ($c = 0; $c < $n; $c++) {
                if ($modules[$r][$c] === 1) {
                    $x = $c + $margin;
                    $y = $r + $margin;
                    $d .= "M{$x},{$y}h1v1h-1z";
                }
            }
        }

        return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $sizePx . '" height="' . $sizePx . '" viewBox="0 0 ' . $viewSize . ' ' . $viewSize . '" shape-rendering="crispEdges"><rect width="' . $viewSize . '" height="' . $viewSize . '" fill="#ffffff"/><path d="' . $d . '" fill="#0f172a"/></svg>';
    }
}
