<?php

declare(strict_types=1);

if ($argc < 3) {
    fwrite(STDERR, "Usage: php src/extract.php <pdf_path> <output_dir>\n");
    exit(1);
}

$pdfPath = $argv[1];
$outputDir = rtrim($argv[2], '/');

if (!is_file($pdfPath)) {
    fwrite(STDERR, "[ERROR] PDF not found: {$pdfPath}\n");
    exit(1);
}

if (!is_dir($outputDir) && !mkdir($outputDir, 0775, true) && !is_dir($outputDir)) {
    fwrite(STDERR, "[ERROR] Cannot create output dir: {$outputDir}\n");
    exit(1);
}

$pdf = file_get_contents($pdfPath);

if ($pdf === false) {
    fwrite(STDERR, "[ERROR] Cannot read PDF: {$pdfPath}\n");
    exit(1);
}

$signatures = extractPdfSignatures($pdf);

if (count($signatures) === 0) {
    echo "[-] Signatures not found\n";
    exit(2);
}

echo "[+] Found signatures: " . count($signatures) . PHP_EOL;

foreach ($signatures as $index => $signature) {
    $num = $index + 1;

    $sigPath = "{$outputDir}/signature_{$num}.p7s";
    $signedDataPath = "{$outputDir}/signed_data_{$num}.bin";
    $certsPath = "{$outputDir}/certs_{$num}.pem";

    file_put_contents($sigPath, $signature['contents']);

    echo PHP_EOL;
    echo "=== Signature #{$num} ===" . PHP_EOL;
    echo "[+] ByteRange: [" . implode(', ', $signature['byte_range']) . "]" . PHP_EOL;
    echo "[+] Contents size: " . strlen($signature['contents']) . " bytes" . PHP_EOL;
    echo "[+] Saved signature: {$sigPath}" . PHP_EOL;

    $signedBytes = buildSignedBytes($pdf, $signature['byte_range']);
    file_put_contents($signedDataPath, $signedBytes);

    echo "[+] Saved signed data: {$signedDataPath}" . PHP_EOL;
    echo "[+] signed_data SHA256: " . hash('sha256', $signedBytes) . PHP_EOL;

    $cmsDigest = extractMessageDigestFromCms($sigPath);

    if ($cmsDigest !== null) {
        echo "[+] CMS messageDigest: {$cmsDigest}" . PHP_EOL;

        if (hash('sha256', $signedBytes) === strtolower($cmsDigest)) {
            echo "[OK] SHA256 matches CMS messageDigest" . PHP_EOL;
        } else {
            echo "[WARN] SHA256 does NOT match CMS messageDigest" . PHP_EOL;
        }
    } else {
        echo "[WARN] Could not extract CMS messageDigest via openssl print" . PHP_EOL;
    }

    verifyCmsSignature($sigPath, $signedDataPath);

    extractCertificates($sigPath, $certsPath);
}

/**
 * Extracts PDF signatures by finding /ByteRange and /Contents.
 *
 * Works for common PDF signatures:
 * /ByteRange [0 67099 72019 3022643]
 * /Contents <3082...0000>
 */
function extractPdfSignatures(string $pdf): array
{
    $result = [];

    $pattern = '~\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\].{0,20000}?\/Contents\s*<([0-9A-Fa-f\s]+)>~s';

    if (!preg_match_all($pattern, $pdf, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        $altPattern = '~\/Contents\s*<([0-9A-Fa-f\s]+)>.{0,20000}?\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]~s';

        if (!preg_match_all($altPattern, $pdf, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        foreach ($matches as $match) {
            $hex = preg_replace('/\s+/', '', $match[1][0]);
            $contents = hex2binSafe($hex);

            if ($contents === null) {
                continue;
            }

            $contents = rtrim($contents, "\x00");

            $result[] = [
                'byte_range' => [
                    (int)$match[2][0],
                    (int)$match[3][0],
                    (int)$match[4][0],
                    (int)$match[5][0],
                ],
                'contents' => $contents,
            ];
        }

        return $result;
    }

    foreach ($matches as $match) {
        $hex = preg_replace('/\s+/', '', $match[5][0]);
        $contents = hex2binSafe($hex);

        if ($contents === null) {
            continue;
        }

        $contents = rtrim($contents, "\x00");

        $result[] = [
            'byte_range' => [
                (int)$match[1][0],
                (int)$match[2][0],
                (int)$match[3][0],
                (int)$match[4][0],
            ],
            'contents' => $contents,
        ];
    }

    return $result;
}

function hex2binSafe(string $hex): ?string
{
    if ($hex === '' || strlen($hex) % 2 !== 0) {
        return null;
    }

    if (!ctype_xdigit($hex)) {
        return null;
    }

    $bin = hex2bin($hex);

    return $bin === false ? null : $bin;
}

function buildSignedBytes(string $pdf, array $byteRange): string
{
    [$offset1, $length1, $offset2, $length2] = $byteRange;

    return substr($pdf, $offset1, $length1) . substr($pdf, $offset2, $length2);
}

function runCommand(array $command): array
{
    $escaped = array_map('escapeshellarg', $command);
    $cmd = implode(' ', $escaped) . ' 2>&1';

    exec($cmd, $output, $code);

    return [
        'code' => $code,
        'output' => implode(PHP_EOL, $output),
    ];
}

function verifyCmsSignature(string $sigPath, string $signedDataPath): void
{
    $result = runCommand([
        'openssl',
        'cms',
        '-verify',
        '-binary',
        '-inform',
        'DER',
        '-in',
        $sigPath,
        '-content',
        $signedDataPath,
        '-noverify',
        '-out',
        '/dev/null',
    ]);

    if ($result['code'] === 0) {
        echo "[OK] CMS verification successful" . PHP_EOL;
        return;
    }

    echo "[WARN] CMS verification failed" . PHP_EOL;
    echo $result['output'] . PHP_EOL;
}

function extractCertificates(string $sigPath, string $certsPath): void
{
    $result = runCommand([
        'openssl',
        'pkcs7',
        '-inform',
        'DER',
        '-in',
        $sigPath,
        '-print_certs',
        '-out',
        $certsPath,
    ]);

    if ($result['code'] === 0) {
        echo "[+] Extracted certs: {$certsPath}" . PHP_EOL;

        $certInfo = runCommand([
            'openssl',
            'x509',
            '-in',
            $certsPath,
            '-noout',
            '-subject',
            '-issuer',
            '-dates',
            '-serial',
            '-fingerprint',
            '-sha256',
        ]);

        if ($certInfo['code'] === 0) {
            echo "[+] Certificate info:" . PHP_EOL;
            echo $certInfo['output'] . PHP_EOL;
        }

        return;
    }

    echo "[WARN] Could not extract certificates" . PHP_EOL;
    echo $result['output'] . PHP_EOL;
}

function extractMessageDigestFromCms(string $sigPath): ?string
{
    $result = runCommand([
        'openssl',
        'cms',
        '-inform',
        'DER',
        '-in',
        $sigPath,
        '-cmsout',
        '-print',
    ]);

    if ($result['code'] !== 0) {
        return null;
    }

    $output = $result['output'];

    if (!preg_match('/object:\s*messageDigest.*?OCTET STRING:\s*(.*?)(?:\n\s*object:|\n\s*signatureAlgorithm:|\n\s*unsignedAttrs:|\z)/s', $output, $m)) {
        return null;
    }

    $block = $m[1];
    $hex = '';

    foreach (explode("\n", $block) as $line) {
        // Формат OpenSSL:
        // 0000 - 02 9e 75 ba ...   ..u.
        if (!preg_match('/^\s*[0-9a-fA-F]{4}\s*-\s*(.+)$/', $line, $lineMatch)) {
            continue;
        }

        $hexPart = $lineMatch[1];

        // Отрезаем ASCII-часть справа, она отделена несколькими пробелами
        $hexPart = preg_split('/\s{3,}/', trim($hexPart))[0] ?? '';

        // Убираем дефис между группами байтов
        $hexPart = str_replace('-', ' ', $hexPart);

        preg_match_all('/\b[0-9a-fA-F]{2}\b/', $hexPart, $bytes);

        if (!empty($bytes[0])) {
            $hex .= implode('', $bytes[0]);
        }
    }

    return $hex !== '' ? strtolower($hex) : null;
}