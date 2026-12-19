# For production deployments, pin this base image to an explicit sha256 digest.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000

RUN addgroup --system chaos && adduser --system --ingroup chaos --no-create-home chaos

WORKDIR /app

COPY requirements.txt chaos_control_relay.py ./
RUN chmod 0555 /app && chmod 0444 /app/requirements.txt /app/chaos_control_relay.py

USER chaos

EXPOSE 10000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request; p = os.environ.get('PORT', '10000'); urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=3).read()"

CMD ["python3", "chaos_control_relay.py"]
