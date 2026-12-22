FROM python:3.14-slim-trixie

WORKDIR /app
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

COPY services/common /app/common
COPY services/machine-sim/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY services/machine-sim/sim.py /app/sim.py

EXPOSE 8090
CMD ["python", "/app/sim.py"]
