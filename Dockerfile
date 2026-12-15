FROM ubuntu:26.04

ENV LANG=C.UTF-8

RUN apt update && apt install -y --no-install-recommends \
  build-essential \
  gcc \
  gdb \
  make \
  git \
  check \
  pkg-config \
  python3 \
  netcat-openbsd \
  libncurses-dev \
  valgrind \
  && rm -rf /var/lib/apt/lists/*
