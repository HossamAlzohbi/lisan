# Build: docker build -t lisan .
# Run:   docker run --rm -v "$PWD/out:/out" lisan scan --demo-level 2 --out /out
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /lisan ./cmd/lisan

# distroless: no shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /lisan /lisan
USER nonroot:nonroot
ENTRYPOINT ["/lisan"]
