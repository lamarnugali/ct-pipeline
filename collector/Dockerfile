# Collector / producer service: extracts crt.sh, RIPEstat and Google CT data
# on a schedule and loads it into PostgreSQL.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=UTC

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY ctpipeline ./ctpipeline

# run as an unprivileged user
RUN useradd --create-home --uid 10001 collector
USER collector

HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
  CMD python -c "import psycopg2,os; psycopg2.connect(host=os.environ['PGHOST'],dbname=os.environ['PGDATABASE'],user=os.environ['PGUSER'],password=os.environ['PGPASSWORD']).close()"

ENTRYPOINT ["python", "-m", "ctpipeline"]
CMD ["schedule"]
