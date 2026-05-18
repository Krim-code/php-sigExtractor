<?php

declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');

try {
    $url = $_GET['url'] ?? '';

    if ($url === '') {
        throw new RuntimeException('Передай url: /check_pdf_signature.php?url=https://example.com/file.pdf');
    }

    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        throw new RuntimeException('Некорректный URL');
    }

    $parts = parse_url($url);
    if (!in_array($parts['scheme'] ?? '', ['http', 'https'], true)) {
        throw new RuntimeException('Разрешены только http/https');
    }

    $tmpDir = __DIR__ . '/tmp_pdf_sig';
    if (!is_dir($tmpDir)) {
        mkdir($tmpDir, 0777, true);
    }

    $runId = date('Ymd_His') . '_' . bin2hex(random_bytes(4));
    $pdfPath = "{$tmpDir}/{$runId}.pdf";

    downloadFile($url, $pdfPath);

    $pdf = file_get_contents($pdfPath);
    if ($pdf === false || $pdf === '') {
        throw new RuntimeException('Не удалось прочитать PDF');
    }

    if (substr($pdf, 0, 5) !== '%PDF-') {
        throw new RuntimeException('Ссылка отдала не PDF');
    }

    $signatures = extractPdfSignatures($pdf);

    $response = [
        'ok' => count($signatures) > 0,
        'url' => $url,
        'signatures_count' => count($signatures),
        'signatures' => [],
    ];

    foreach ($signatures as $index => $signature) {
        $num = $index + 1;

        $sigPath = "{$tmpDir}/{$runId}_signature_{$num}.p7s";
        $signedDataPath = "{$tmpDir}/{$runId}_signed_data_{$num}.bin";
        $certPath = "{$tmpDir}/{$runId}_cert_{$num}.pem";

        file_put_contents($sigPath, $signature['contents']);

        $signedData = buildSignedBytes($pdf, $signature['byte_range']);
        file_put_contents($signedDataPath, $signedData);

        $verify = runCommand([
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

        $certExtract = runCommand([
            'openssl',
            'pkcs7',
            '-inform',
            'DER',
            '-in',
            $sigPath,
            '-print_certs',
            '-out',
            $certPath,
        ]);

        $certInfo = null;

        if ($certExtract['code'] === 0 && is_file($certPath)) {
            $certRaw = runCommand([
                'openssl',
                'x509',
                '-in',
                $certPath,
                '-noout',
                '-subject',
                '-issuer',
                '-dates',
                '-serial',
                '-fingerprint',
                '-sha256',
            ]);

            if ($certRaw['code'] === 0) {
                $certInfo = parseCertInfo($certRaw['output']);
            }
        }

        $response['signatures'][] = [
            'number' => $num,
            'byte_range' => $signature['byte_range'],
            'contents_size' => strlen($signature['contents']),
            'signed_data_sha256' => hash('sha256', $signedData),
            'cms_verify_ok' => $verify['code'] === 0,
            'cms_verify_output' => trim($verify['output']),
            'certificate' => $certInfo,
        ];
    }

    echo json_encode($response, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    http_response_code(400);

    echo json_encode([
        'ok' => false,
        'error' => $e->getMessage(),
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

function downloadFile(string $url, string $target): void
{
    $fp = fopen($target, 'wb');
    if ($fp === false) {
        throw new RuntimeException('Не удалось открыть tmp-файл для записи');
    }

    $ch = curl_init($url);

    curl_setopt_array($ch, [
        CURLOPT_FILE => $fp,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_CONNECTTIMEOUT => 15,
        CURLOPT_TIMEOUT => 90,
        CURLOPT_USERAGENT => 'PDF-Signature-Checker/1.0',
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
    ]);

    $ok = curl_exec($ch);
    $err = curl_error($ch);
    $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

    curl_close($ch);
    fclose($fp);

    if (!$ok || $code >= 400) {
        @unlink($target);
        throw new RuntimeException("Не удалось скачать файл. HTTP {$code}. {$err}");
    }

    if (!is_file($target) || filesize($target) === 0) {
        throw new RuntimeException('Скачанный файл пустой');
    }
}

function extractPdfSignatures(string $pdf): array
{
    $result = [];

    $patterns = [
        '~\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\].{0,30000}?\/Contents\s*<([0-9A-Fa-f\s]+)>~s',
        '~\/Contents\s*<([0-9A-Fa-f\s]+)>.{0,30000}?\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]~s',
    ];

    foreach ($patterns as $patternIndex => $pattern) {
        if (!preg_match_all($pattern, $pdf, $matches, PREG_SET_ORDER)) {
            continue;
        }

        foreach ($matches as $m) {
            if ($patternIndex === 0) {
                $byteRange = [(int)$m[1], (int)$m[2], (int)$m[3], (int)$m[4]];
                $hex = preg_replace('/\s+/', '', $m[5]);
            } else {
                $byteRange = [(int)$m[2], (int)$m[3], (int)$m[4], (int)$m[5]];
                $hex = preg_replace('/\s+/', '', $m[1]);
            }

            if ($hex === '' || strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) {
                continue;
            }

            $contents = hex2bin($hex);
            if ($contents === false) {
                continue;
            }

            $result[] = [
                'byte_range' => $byteRange,
                'contents' => rtrim($contents, "\x00"),
            ];
        }

        if ($result) {
            break;
        }
    }

    return $result;
}

function buildSignedBytes(string $pdf, array $br): string
{
    return substr($pdf, $br[0], $br[1]) . substr($pdf, $br[2], $br[3]);
}

function runCommand(array $parts): array
{
    $cmd = implode(' ', array_map('escapeshellarg', $parts)) . ' 2>&1';
    exec($cmd, $out, $code);

    return [
        'code' => $code,
        'output' => implode("\n", $out),
    ];
}

function parseCertInfo(string $raw): array
{
    $info = ['raw' => $raw];

    foreach (explode("\n", $raw) as $line) {
        $line = trim($line);

        if (str_starts_with($line, 'subject=')) {
            $info['subject'] = substr($line, 8);
        } elseif (str_starts_with($line, 'issuer=')) {
            $info['issuer'] = substr($line, 7);
        } elseif (str_starts_with($line, 'notBefore=')) {
            $info['not_before'] = substr($line, 10);
        } elseif (str_starts_with($line, 'notAfter=')) {
            $info['not_after'] = substr($line, 9);
        } elseif (str_starts_with($line, 'serial=')) {
            $info['serial'] = substr($line, 7);
        } elseif (str_starts_with($line, 'sha256 Fingerprint=')) {
            $info['sha256_fingerprint'] = substr($line, 19);
        }
    }

    return $info;
}
