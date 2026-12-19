# Go net/http HTTPS service with crypto/tls defaults, built by Go 1.27.5
# from a module whose go.mod still says go 1.23 (tlsmlkem defaults to 0).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /server .

FROM scratch
COPY --from=build /server /server
USER 65534:65534
EXPOSE 8443
ENTRYPOINT ["/server"]
