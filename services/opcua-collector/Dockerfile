FROM python:3.14-slim-trixie

WORKDIR /app
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

COPY services/common /app/common
COPY services/opcua-collector/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY services/opcua-collector/collector.py /app/collector.py

CMD ["python", "/app/collector.py"]
