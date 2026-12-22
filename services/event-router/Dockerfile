FROM python:3.14-slim-trixie

WORKDIR /app
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

COPY services/common /app/common
COPY services/event-router/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY services/event-router/app.py /app/app.py

EXPOSE 8091
CMD ["python", "/app/app.py"]
