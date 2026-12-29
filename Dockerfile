FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV VCC_DB_PATH=/app/data/vcc_certificates.db

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY clusters.xlsx .

RUN mkdir -p /app/data && \
    chgrp -R 0 /app && \
    chmod -R g=u /app

EXPOSE 8080

CMD ["python", "app.py"]
