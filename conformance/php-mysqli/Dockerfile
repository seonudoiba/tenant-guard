FROM php:8.3-cli
RUN docker-php-ext-install -j2 mysqli pdo_mysql >/dev/null
COPY php/ /t/
CMD ["php", "/t/mysqli.php"]
