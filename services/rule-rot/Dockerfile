FROM rustlang/rust:nightly AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* ./

# Dummy build to cache deps
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release

# Copy real source and rebuild with verbose output
COPY src ./src
RUN cargo build --release --verbose

FROM debian:bullseye-slim
RUN apt-get update && apt-get install -y libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/rule-rot /usr/local/bin/rule-rot
EXPOSE 8083
CMD ["rule-rot"]