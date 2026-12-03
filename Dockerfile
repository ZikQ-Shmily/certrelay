FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
ARG TARGETOS TARGETARCH
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/certrelay .

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && addgroup -g 10001 certrelay && \
    adduser -D -H -u 10001 -G certrelay certrelay && \
    install -d -m 0700 -o 10001 -g 10001 /data
COPY --from=build /out/certrelay /usr/local/bin/certrelay
ENV CERTRELAY_ADDR=:8080 CERTRELAY_DATA_DIR=/data
USER 10001:10001
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=4s CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/certrelay"]
