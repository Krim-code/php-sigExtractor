FROM php:8.3-cli-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssl \
        ca-certificates \
        git \
        unzip \
        pkg-config \
        libcurl4-openssl-dev \
    && docker-php-ext-install curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY check_pdf_signature.php /app/check_pdf_signature.php

RUN mkdir -p /app/tmp_pdf_sig \
    && chmod 0777 /app/tmp_pdf_sig

CMD ["php", "-S", "0.0.0.0:8080", "-t", "/app"]