# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X main.version=${VERSION}" -o /out/veilgate ./cmd/veilgate && \
    CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X main.version=${VERSION}" -o /out/veilgate-admin ./cmd/admin

FROM alpine:3.22
ARG VERSION=dev
LABEL org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates && \
    mkdir -p /home/nonroot/.veilgate/rules /etc/veilgate
COPY --from=build /out/veilgate /veilgate
# Admin dashboard binary. Not started by default; run it with
#   --entrypoint /veilgate-admin  (it binds 127.0.0.1:8888 unless --addr is set,
#   and prints a one-time first-run password to its log).
COPY --from=build /out/veilgate-admin /veilgate-admin
COPY configs/veilgate.yaml /etc/veilgate/veilgate.yaml
ENV HOME=/home/nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/veilgate"]
CMD ["-config", "/etc/veilgate/veilgate.yaml"]
