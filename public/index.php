<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/PdfSignatureExtractor.php';

use App\PdfSignatureExtractor;

$storageDir = realpath(__DIR__ . '/../storage') ?: __DIR__ . '/../storage';
$inputDir = $storageDir . '/input';
$outputBaseDir = $storageDir . '/output';

@mkdir($inputDir, 0775, true);
@mkdir($outputBaseDirDir ?? $outputBaseDir, 0775, true);

$report = null;
$error = null;
$runId = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        if (!isset($_FILES['pdf'])) {
    throw new RuntimeException(
        'Файл не пришёл в $_FILES. Проверь, что выбран PDF и у формы стоит enctype="multipart/form-data".'
    );
}

$uploadError = $_FILES['pdf']['error'];

if ($uploadError !== UPLOAD_ERR_OK) {
    $uploadErrors = [
        UPLOAD_ERR_INI_SIZE   => 'Файл больше upload_max_filesize в php.ini.',
        UPLOAD_ERR_FORM_SIZE  => 'Файл больше MAX_FILE_SIZE из формы.',
        UPLOAD_ERR_PARTIAL    => 'Файл загрузился только частично.',
        UPLOAD_ERR_NO_FILE    => 'Файл не выбран.',
        UPLOAD_ERR_NO_TMP_DIR => 'Нет временной директории для загрузок.',
        UPLOAD_ERR_CANT_WRITE => 'PHP не смог записать файл на диск.',
        UPLOAD_ERR_EXTENSION  => 'PHP-расширение остановило загрузку.',
    ];

    $message = $uploadErrors[$uploadError] ?? 'Неизвестная ошибка загрузки.';

    throw new RuntimeException(
        "PDF не загрузился. Код ошибки: {$uploadError}. {$message}"
    );
}

        $originalName = $_FILES['pdf']['name'] ?? 'document.pdf';
        $ext = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));

        if ($ext !== 'pdf') {
            throw new RuntimeException('Нужен PDF. Не docx, не картинка, не тёмная материя.');
        }

        $runId = date('Ymd_His') . '_' . bin2hex(random_bytes(4));

        $runInputDir = $inputDir . '/' . $runId;
        $runOutputDir = $outputBaseDir . '/' . $runId;

        mkdir($runInputDir, 0775, true);
        mkdir($runOutputDir, 0775, true);

        $pdfPath = $runInputDir . '/document.pdf';

        if (!move_uploaded_file($_FILES['pdf']['tmp_name'], $pdfPath)) {
            throw new RuntimeException('Не смог сохранить PDF внутри контейнера.');
        }

        $extractor = new PdfSignatureExtractor();
        $report = $extractor->process($pdfPath, $runOutputDir);
        $report['run_id'] = $runId;
        $report['original_name'] = $originalName;
    } catch (Throwable $e) {
        $error = $e->getMessage();
    }
}

function e(?string $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function statusBadge(bool|null $value): string
{
    if ($value === true) {
        return '<span class="badge ok">OK</span>';
    }

    if ($value === false) {
        return '<span class="badge warn">FAIL</span>';
    }

    return '<span class="badge neutral">N/A</span>';
}

function downloadLink(string $runId, string $file): string
{
    return '/?download=' . urlencode($runId . '/' . $file);
}

if (isset($_GET['download'])) {
    $relative = (string)$_GET['download'];

    if (str_contains($relative, '..') || str_starts_with($relative, '/')) {
        http_response_code(400);
        exit('Bad path');
    }

    $filePath = $outputBaseDir . '/' . $relative;

    if (!is_file($filePath)) {
        http_response_code(404);
        exit('File not found');
    }

    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . basename($filePath) . '"');
    header('Content-Length: ' . filesize($filePath));

    readfile($filePath);
    exit;
}

?>
<!doctype html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>PDF Signature Extractor</title>
    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            background:
                radial-gradient(circle at top left, rgba(90, 40, 160, 0.35), transparent 32rem),
                radial-gradient(circle at bottom right, rgba(0, 180, 180, 0.22), transparent 30rem),
                #0b0f17;
            color: #e6edf3;
            font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }

        .wrap {
            width: min(1100px, calc(100% - 32px));
            margin: 0 auto;
            padding: 48px 0;
        }

        .hero {
            margin-bottom: 28px;
        }

        h1 {
            margin: 0 0 8px;
            font-size: 40px;
            letter-spacing: -0.04em;
        }

        .subtitle {
            margin: 0;
            color: #9da7b3;
            font-size: 16px;
        }

        .card {
            background: rgba(18, 24, 36, 0.86);
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 24px;
            box-shadow: 0 22px 70px rgba(0, 0, 0, 0.35);
            padding: 24px;
            backdrop-filter: blur(18px);
            margin-bottom: 24px;
        }

        .upload-box {
            border: 1px dashed rgba(148, 163, 184, 0.45);
            border-radius: 20px;
            padding: 26px;
            background: rgba(255, 255, 255, 0.03);
        }

        input[type=file] {
            width: 100%;
            padding: 16px;
            background: #0f172a;
            border: 1px solid rgba(148, 163, 184, 0.25);
            border-radius: 16px;
            color: #dbeafe;
        }

        button {
            margin-top: 16px;
            border: 0;
            border-radius: 16px;
            background: linear-gradient(135deg, #8b5cf6, #06b6d4);
            color: white;
            padding: 14px 20px;
            font-weight: 800;
            cursor: pointer;
            font-size: 15px;
        }

        button:hover {
            filter: brightness(1.08);
        }

        .error {
            border-color: rgba(248, 113, 113, 0.5);
            background: rgba(127, 29, 29, 0.25);
            color: #fecaca;
        }

        .sig {
            border-top: 1px solid rgba(148, 163, 184, 0.18);
            padding-top: 20px;
            margin-top: 20px;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 14px;
        }

        .item {
            background: rgba(15, 23, 42, 0.72);
            border: 1px solid rgba(148, 163, 184, 0.14);
            border-radius: 16px;
            padding: 14px;
            overflow-wrap: anywhere;
        }

        .label {
            display: block;
            color: #93a4b8;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: .08em;
            margin-bottom: 7px;
        }

        .value {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 13px;
        }

        .badge {
            display: inline-flex;
            align-items: center;
            border-radius: 999px;
            padding: 5px 10px;
            font-size: 12px;
            font-weight: 800;
        }

        .ok {
            color: #bbf7d0;
            background: rgba(22, 163, 74, 0.22);
            border: 1px solid rgba(34, 197, 94, 0.28);
        }

        .warn {
            color: #fecaca;
            background: rgba(220, 38, 38, 0.22);
            border: 1px solid rgba(248, 113, 113, 0.28);
        }

        .neutral {
            color: #cbd5e1;
            background: rgba(100, 116, 139, 0.22);
            border: 1px solid rgba(148, 163, 184, 0.28);
        }

        pre {
            margin: 10px 0 0;
            padding: 14px;
            overflow-x: auto;
            background: #020617;
            border: 1px solid rgba(148, 163, 184, 0.14);
            border-radius: 14px;
            color: #d1d5db;
            font-size: 12px;
        }

        a {
            color: #67e8f9;
            text-decoration: none;
            font-weight: 700;
        }

        a:hover {
            text-decoration: underline;
        }

        .downloads {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 14px;
        }

        .download {
            display: inline-flex;
            border: 1px solid rgba(103, 232, 249, 0.22);
            background: rgba(8, 145, 178, 0.14);
            border-radius: 999px;
            padding: 8px 12px;
        }

        @media (max-width: 760px) {
            .grid {
                grid-template-columns: 1fr;
            }

            h1 {
                font-size: 30px;
            }
        }
    </style>
</head>
<body>
<div class="wrap">
    <div class="hero">
        <h1>PDF Signature Extractor</h1>
        <p class="subtitle">Закинул PDF → вытащил .p7s → проверил CMS → получил артефакты
        </p>
    </div>

    <div class="card">
        <form method="post" enctype="multipart/form-data">
            <div class="upload-box">
                <input type="file" name="pdf" accept="application/pdf,.pdf" required>
                <button type="submit">Прогнать PDF</button>
            </div>
        </form>
    </div>

    <?php if ($error): ?>
        <div class="card error">
            <strong>Ошибка:</strong> <?= e($error) ?>
        </div>
    <?php endif; ?>

    <?php if ($report): ?>
        <div class="card">
            <h2>Результат</h2>

            <div class="grid">
                <div class="item">
                    <span class="label">Файл</span>
                    <span class="value"><?= e($report['original_name'] ?? $report['pdf']) ?></span>
                </div>

                <div class="item">
                    <span class="label">Найдено подписей</span>
                    <span class="value"><?= (int)$report['signatures_count'] ?></span>
                </div>
            </div>

            <?php if ((int)$report['signatures_count'] === 0): ?>
                <p>Подписей не найдено. PDF голый, как сервер без firewall.</p>
            <?php endif; ?>

            <?php foreach ($report['signatures'] as $sig): ?>
                <div class="sig">
                    <h3>Подпись #<?= (int)$sig['number'] ?></h3>

                    <div class="grid">
                        <div class="item">
                            <span class="label">ByteRange</span>
                            <span class="value">[<?= e(implode(', ', $sig['byte_range'])) ?>]</span>
                        </div>

                        <div class="item">
                            <span class="label">Размер CMS / P7S</span>
                            <span class="value"><?= (int)$sig['contents_size'] ?> bytes</span>
                        </div>

                        <div class="item">
                            <span class="label">SHA256 signed_data.bin</span>
                            <span class="value"><?= e($sig['signed_data_sha256']) ?></span>
                        </div>

                        <div class="item">
                            <span class="label">CMS messageDigest</span>
                            <span class="value"><?= e($sig['cms_message_digest'] ?? 'N/A') ?></span>
                        </div>

                        <div class="item">
                            <span class="label">Digest match</span>
                            <?= statusBadge($sig['digest_matches']) ?>
                        </div>

                        <div class="item">
                            <span class="label">CMS verify</span>
                            <?= statusBadge((bool)$sig['cms_verify_ok']) ?>
                        </div>
                    </div>

                    <div class="downloads">
                        <a class="download" href="<?= e(downloadLink($report['run_id'], $sig['files']['signature'])) ?>">Скачать .p7s</a>
                        <a class="download" href="<?= e(downloadLink($report['run_id'], $sig['files']['signed_data'])) ?>">Скачать signed_data.bin</a>
                        <a class="download" href="<?= e(downloadLink($report['run_id'], $sig['files']['certs'])) ?>">Скачать certs.pem</a>
                    </div>

                    <?php if (!empty($sig['cert_info'])): ?>
                        <h4>Сертификат</h4>
                        <pre><?= e($sig['cert_info']) ?></pre>
                    <?php endif; ?>

                    <?php if (!empty($sig['cms_verify_output'])): ?>
                        <h4>OpenSSL verify output</h4>
                        <pre><?= e($sig['cms_verify_output']) ?></pre>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>
</div>
</body>
</html>