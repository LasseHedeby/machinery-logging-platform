FROM python:3.14-slim-trixie

WORKDIR /app
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

COPY services/common /app/common
COPY services/audit-anchor/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY services/audit-anchor/chain.py /app/chain.py
COPY services/audit-anchor/witness.py /app/witness.py
COPY services/audit-anchor/app.py /app/app.py
COPY services/audit-anchor/verify.py /app/verify.py

EXPOSE 8080
CMD ["python", "/app/app.py"]
