# The proof agent of the ThreatCode AgentCore lab.
# AgentCore Runtime needs a linux/arm64 image that serves HTTP on 0.0.0.0:8080
# (POST /invocations, GET /ping). The build context is lab/agentcore; the
# .dockerignore there lets only the three files below into it.
FROM public.ecr.aws/docker/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && pip freeze > /app/requirements.lock

COPY agent/proof_agent.py agent/lab_whoami.py /app/

RUN useradd --system --uid 10001 --no-create-home tclab
USER 10001

EXPOSE 8080
CMD ["/usr/local/bin/python3", "/app/proof_agent.py"]
