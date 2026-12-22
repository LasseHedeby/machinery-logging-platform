FROM python:3.14-slim-trixie AS base

WORKDIR /app
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

COPY services/common /app/common
COPY services/console/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY services/console/store.py /app/store.py
COPY services/console/integrations.py /app/integrations.py
COPY services/console/views.py /app/views.py
COPY services/console/app.py /app/app.py

# Docker CLI + Compose plugin for the update center (apply = compose pull && up -d).
# The console mounts the Docker socket for this purpose only (see docs/security notes).
FROM docker:cli AS docker-cli

FROM base
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
ARG COMPOSE_VERSION=v2.40.0
ADD https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}/docker-compose-linux-x86_64 /usr/local/libexec/docker/cli-plugins/docker-compose
RUN chmod +x /usr/local/libexec/docker/cli-plugins/docker-compose

EXPOSE 8080
CMD ["python", "/app/app.py"]
