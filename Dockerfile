FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o capture-controller .

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y tcpdump && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /captures && chmod 777 /captures
COPY --from=builder /app/capture-controller /usr/local/bin/
CMD ["capture-controller"]
