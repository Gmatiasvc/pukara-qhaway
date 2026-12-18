FROM nginx:1.27-alpine

COPY nginx/pukara.conf /etc/nginx/nginx.conf
COPY webroot /var/www/pukara

# Reconstruye .git expuesto dentro de la imagen sin anidarlo en el repositorio host
RUN mkdir -p /var/www/pukara/.git \
    && cp /var/www/pukara/git_leak/HEAD /var/www/pukara/.git/HEAD \
    && cp /var/www/pukara/git_leak/config /var/www/pukara/.git/config \
    && rm -rf /var/www/pukara/git_leak \
    && chmod -R a+rX /var/www/pukara

EXPOSE 80
