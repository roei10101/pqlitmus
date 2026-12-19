# PHP 8.5 on Apache httpd with mod_php and mod_ssl: the official
# php:8.5-apache image, trixie variant (Debian 13, system OpenSSL 3.5), as in
# php-apache-good, but httpd.conf allows only TLS 1.2 (SSLProtocol).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/php:8.5-apache-trixie@sha256:256c25149bca6639f538ece3c5dda90684409227dec546b87ca174950569b8f1
RUN mkdir -p /etc/apache2/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/apache2/tls/key.pem -out /etc/apache2/tls/cert.pem \
      -subj /CN=php-apache-example -days 3650 \
 && chmod 0444 /etc/apache2/tls/key.pem
COPY httpd.conf /etc/apache2/pqassay.conf
COPY index.php /var/www/html/index.php
USER www-data
EXPOSE 8443
ENTRYPOINT ["apache2", "-DFOREGROUND", "-f", "/etc/apache2/pqassay.conf"]
