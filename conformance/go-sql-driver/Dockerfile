FROM golang:1.23
WORKDIR /t
COPY go-sql-driver/main.go /t/
RUN go mod init conformance >/dev/null 2>&1 && go get github.com/go-sql-driver/mysql@v1.8.1 >/dev/null 2>&1 && go build -o /check .
CMD ["/check"]
