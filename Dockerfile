# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/labrat ./cmd/labrat \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/labrat /labrat
# trivy matches container image SBOMs (static binary; its DB downloads to /data/trivy on first use)
COPY --from=mirror.gcr.io/aquasec/trivy:0.77.0 /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=build --chown=65532:65532 /out/data /data
ENV LABRAT_DATA=/data LABRAT_LISTEN=:8080
VOLUME /data
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/labrat"]
