FROM python:3.15-slim-trixie
RUN apt-get update && apt-get install --yes --no-install-recommends iproute2 nsd tcpdump unbound && rm -rf /var/lib/apt/lists/*
COPY dist /dist
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --require-hashes --requirement /requirements.txt && pip install --no-cache-dir --no-deps /dist/*.whl
COPY lab /tests/lab
ENV PYTHONPATH=/
CMD ["bash", "/tests/lab/start.sh"]
