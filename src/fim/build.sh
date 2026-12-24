#!/usr/bin/env bash
set -eo pipefail

g++ -std=c++17 -O2 main.cpp -o fim_agent -lssl -lcrypto -lsqlite3 -lcurl
