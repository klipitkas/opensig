FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/opensig ./cmd/opensig

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/opensig /usr/local/bin/opensig
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/opensig"]
CMD ["serve", "--addr", ":8080"]
