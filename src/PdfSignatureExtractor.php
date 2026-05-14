<?php

declare(strict_types=1);

namespace App;

final class PdfSignatureExtractor
{
    public function process(string $pdfPath, string $outputDir): array
    {
        if (!is_file($pdfPath)) {
            throw new \RuntimeException("PDF not found: {$pdfPath}");
        }

        if (!is_dir($outputDir) && !mkdir($outputDir, 0775, true) && !is_dir($outputDir)) {
            throw new \RuntimeException("Cannot create output dir: {$outputDir}");
        }

        $pdf = file_get_contents($pdfPath);

        if ($pdf === false) {
            throw new \RuntimeException("Cannot read PDF: {$pdfPath}");
        }

        $signatures = $this->extractPdfSignatures($pdf);

        $report = [
            'pdf' => basename($pdfPath),
            'signatures_count' => count($signatures),
            'signatures' => [],
            'ok' => count($signatures) > 0,
        ];

        foreach ($signatures as $index => $signature) {
            $num = $index + 1;

            $sigPath = "{$outputDir}/signature_{$num}.p7s";
            $signedDataPath = "{$outputDir}/signed_data_{$num}.bin";
            $certsPath = "{$outputDir}/certs_{$num}.pem";

            file_put_contents($sigPath, $signature['contents']);

            $signedBytes = $this->buildSignedBytes($pdf, $signature['byte_range']);
            file_put_contents($signedDataPath, $signedBytes);

            $signedDataSha256 = hash('sha256', $signedBytes);
            $cmsDigest = $this->extractMessageDigestFromCms($sigPath);

            $digestMatches = null;
            if ($cmsDigest !== null && strlen($cmsDigest) === 64) {
                $digestMatches = strtolower($cmsDigest) === strtolower($signedDataSha256);
            }

            $cmsVerify = $this->verifyCmsSignature($sigPath, $signedDataPath);
            $certExtract = $this->extractCertificates($sigPath, $certsPath);
            $certInfo = is_file($certsPath) ? $this->getCertificateInfo($certsPath) : null;

            $report['signatures'][] = [
                'number' => $num,
                'byte_range' => $signature['byte_range'],
                'contents_size' => strlen($signature['contents']),
                'signed_data_sha256' => $signedDataSha256,
                'cms_message_digest' => $cmsDigest,
                'digest_matches' => $digestMatches,
                'cms_verify_ok' => $cmsVerify['ok'],
                'cms_verify_output' => $cmsVerify['output'],
                'cert_extract_ok' => $certExtract['ok'],
                'cert_extract_output' => $certExtract['output'],
                'cert_info' => $certInfo,
                'files' => [
                    'signature' => basename($sigPath),
                    'signed_data' => basename($signedDataPath),
                    'certs' => basename($certsPath),
                ],
            ];
        }

        return $report;
    }

    private function extractPdfSignatures(string $pdf): array
    {
        $result = [];

        $pattern = '~\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\].{0,20000}?\/Contents\s*<([0-9A-Fa-f\s]+)>~s';

        if (preg_match_all($pattern, $pdf, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $hex = preg_replace('/\s+/', '', $match[5]);
                $contents = $this->hex2binSafe($hex);

                if ($contents === null) {
                    continue;
                }

                $result[] = [
                    'byte_range' => [
                        (int)$match[1],
                        (int)$match[2],
                        (int)$match[3],
                        (int)$match[4],
                    ],
                    'contents' => rtrim($contents, "\x00"),
                ];
            }

            return $result;
        }

        $altPattern = '~\/Contents\s*<([0-9A-Fa-f\s]+)>.{0,20000}?\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]~s';

        if (preg_match_all($altPattern, $pdf, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $hex = preg_replace('/\s+/', '', $match[1]);
                $contents = $this->hex2binSafe($hex);

                if ($contents === null) {
                    continue;
                }

                $result[] = [
                    'byte_range' => [
                        (int)$match[2],
                        (int)$match[3],
                        (int)$match[4],
                        (int)$match[5],
                    ],
                    'contents' => rtrim($contents, "\x00"),
                ];
            }
        }

        return $result;
    }

    private function hex2binSafe(string $hex): ?string
    {
        if ($hex === '' || strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) {
            return null;
        }

        $bin = hex2bin($hex);

        return $bin === false ? null : $bin;
    }

    private function buildSignedBytes(string $pdf, array $byteRange): string
    {
        [$offset1, $length1, $offset2, $length2] = $byteRange;

        return substr($pdf, $offset1, $length1) . substr($pdf, $offset2, $length2);
    }

    private function verifyCmsSignature(string $sigPath, string $signedDataPath): array
    {
        $result = $this->runCommand([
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

        return [
            'ok' => $result['code'] === 0,
            'output' => $result['output'],
        ];
    }

    private function extractCertificates(string $sigPath, string $certsPath): array
    {
        $result = $this->runCommand([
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

        return [
            'ok' => $result['code'] === 0,
            'output' => $result['output'],
        ];
    }

    private function getCertificateInfo(string $certsPath): ?string
    {
        $result = $this->runCommand([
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

        return $result['code'] === 0 ? $result['output'] : null;
    }

    private function extractMessageDigestFromCms(string $sigPath): ?string
    {
        $result = $this->runCommand([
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

        if (!preg_match(
            '/object:\s*messageDigest.*?OCTET STRING:\s*(.*?)(?:\n\s*signatureAlgorithm:|\n\s*object:|\n\s*unsignedAttrs:|\z)/s',
            $output,
            $m
        )) {
            return null;
        }

        $block = $m[1];
        $hex = '';

        foreach (explode("\n", $block) as $line) {
            if (!preg_match('/^\s*[0-9a-fA-F]{4}\s*-\s*([0-9a-fA-F]{2}(?:[\s-]+[0-9a-fA-F]{2})*)/', $line, $lineMatch)) {
                continue;
            }

            $hexPart = str_replace('-', ' ', $lineMatch[1]);
            preg_match_all('/[0-9a-fA-F]{2}/', $hexPart, $bytes);

            if (!empty($bytes[0])) {
                $hex .= implode('', $bytes[0]);
            }
        }

        return $hex !== '' ? strtolower($hex) : null;
    }

    private function runCommand(array $command): array
    {
        $escaped = array_map('escapeshellarg', $command);
        $cmd = implode(' ', $escaped) . ' 2>&1';

        exec($cmd, $output, $code);

        return [
            'code' => $code,
            'output' => implode(PHP_EOL, $output),
        ];
    }
}