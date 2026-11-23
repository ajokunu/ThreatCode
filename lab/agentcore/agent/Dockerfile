# The proof agent of the ThreatCode AgentCore lab.
# AgentCore Runtime needs a linux/arm64 image that serves HTTP on 0.0.0.0:8080
# (POST /invocations, GET /ping). The build context is lab/agentcore; the
# .dockerignore there lets only the three files below into it.
#
# The base image is pinned by digest: the tag says which image is meant, the digest is what
# is pulled. It is the digest of the image index of 3.12.16-slim-trixie (which 3.12-slim
# also named) as public.ecr.aws answered on 2026-11-22; the index holds the linux/arm64
# image. To move to a newer base, read the new digest with
#   docker buildx imagetools inspect public.ecr.aws/docker/library/python:<tag>
# and change the tag and the digest together.
FROM public.ecr.aws/docker/library/python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Every package the image installs is pinned in requirements.txt by version and by the
# hash of its wheel: pip refuses whatever is not listed there, and builds nothing from source.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /app/requirements.txt \
    && pip check \
    && pip freeze > /app/requirements.lock

COPY agent/proof_agent.py agent/lab_whoami.py /app/

RUN useradd --system --uid 10001 --no-create-home tclab
USER 10001

EXPOSE 8080
CMD ["/usr/local/bin/python3", "/app/proof_agent.py"]
