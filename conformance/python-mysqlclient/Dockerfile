FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends default-libmysqlclient-dev build-essential pkg-config >/dev/null \
 && pip install -q --no-cache-dir "mysqlclient==2.2.*" && rm -rf /var/lib/apt/lists/*
COPY python/ /t/
CMD ["python", "/t/check.py", "mysqlclient"]
