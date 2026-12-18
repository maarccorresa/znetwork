FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends zmap python3 python3-pip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN pip3 install --no-cache-dir psycopg[binary]==3.2.4
WORKDIR /worker
COPY worker.py .
CMD ["python3", "/worker/worker.py"]
