FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    SENTINEL_ENV=production

WORKDIR /app

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --create-home --shell /sbin/nologin sentinel

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip setuptools \
    && pip install --no-cache-dir -r requirements.txt

COPY --chown=sentinel:sentinel app ./app
COPY --chown=sentinel:sentinel collectors ./collectors
COPY --chown=sentinel:sentinel ml ./ml
RUN mkdir -p /app/data && chown -R sentinel:sentinel /app/data && chmod 700 /app/data

USER sentinel

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:' + __import__('os').environ.get('PORT', '8000') + '/api/health', timeout=3)" || exit 1

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --timeout-keep-alive 15"]
