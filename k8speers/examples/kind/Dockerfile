# Build context: the k8speers module root (../..).
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /k8speers ./cmd/k8speers

FROM gcr.io/distroless/static:nonroot
COPY --from=build /k8speers /k8speers
USER 65532:65532
ENTRYPOINT ["/k8speers"]
