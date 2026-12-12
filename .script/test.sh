#!/bin/bash

for t in ./build/test/*; do
  $t || exit 1
done
