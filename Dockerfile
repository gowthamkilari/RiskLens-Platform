FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/srv

RUN useradd --system --uid 10001 --no-create-home app
WORKDIR /srv

COPY services/audit/requirements.txt /srv/requirements.txt
RUN pip install -r requirements.txt

COPY libs/rl_common /srv/rl_common
COPY services/audit/audit_service /srv/audit_service

USER 10001
EXPOSE 8004

HEALTHCHECK --interval=15s --timeout=3s --start-period=25s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8004/health', timeout=2)"

# WEB_CONCURRENCY sets the number of uvicorn workers.
CMD ["uvicorn", "audit_service.main:app", "--host", "0.0.0.0", "--port", "8004", "--no-server-header"]
