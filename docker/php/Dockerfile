FROM php:8.4-cli-alpine

RUN apk add --no-cache \
        postgresql-dev \
        icu-dev \
        libsodium-dev \
        openssl \
    && docker-php-ext-install -j$(nproc) \
        pdo_pgsql \
        intl \
        sodium \
        opcache

WORKDIR /app
