# Clipboard converter: started per job by clipboard-convert-runner.sh with no
# network and a read-only root, removed when the job ends. Never long-lived.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY convert.py /app/convert.py

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["python3", "/app/convert.py"]
