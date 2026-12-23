# Clipboard web app: small and always on (about 40-60 MB). No ffmpeg, no
# image libraries and no Docker socket here: conversions run in the separate,
# on-demand clipboard-convert container.
FROM python:3.12-slim

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY clipboard.py /app/clipboard.py
COPY templates /app/templates
COPY static /app/static

ENV DATA_DIR=/data LISTEN=0.0.0.0:8080 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "/app/clipboard.py"]
