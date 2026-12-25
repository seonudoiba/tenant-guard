FROM python:3.12-slim
RUN pip install -q --no-cache-dir "pymysql[rsa]==1.1.*"
COPY python/ /t/
CMD ["python", "/t/check.py", "pymysql"]
