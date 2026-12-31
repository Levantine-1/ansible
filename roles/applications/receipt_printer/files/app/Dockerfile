# Managed by ansible (roles/applications/receipt_printer). Stdlib only.
FROM python:3.12-alpine
RUN apk add --no-cache tzdata
WORKDIR /app
COPY receipt.py /app/receipt.py
COPY templates /app/templates
USER 10002:10002
ENV PYTHONUNBUFFERED=1
CMD ["python3", "/app/receipt.py"]
