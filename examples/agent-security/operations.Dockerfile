# Build from the repository root. Reference CLI image, not a gateway server.
# Review/pin base image and dependencies by digest/hash before production.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/aegissec
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt "psycopg[binary]>=3.2,<4" \
    && groupadd -g 10001 aegis && useradd -u 10001 -g 10001 -M aegis
COPY aegissec_agent/ aegissec_agent/
# Package initialisation imports the vulnerability engine's secure HTTP helpers.
COPY aegissec_vuln/ aegissec_vuln/
COPY examples/agent-security/postgres-*.sql examples/agent-security/
COPY MANIFEST.sha256 .
USER 10001:10001
ENTRYPOINT ["python","-m","aegissec_agent.operations"]
