---
title: Tellbit demo
emoji: 🛡️
colorFrom: gray
colorTo: blue
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
models:
  - kibokolabs/tellbit
short_description: Score nginx log lines with the Tellbit C core in WebAssembly
---

# Tellbit demo

Paste five or more nginx access log lines of one visitor and see what the real Tellbit C library (`libtinybot`, the
code behind the `tinybotd` daemon of [Tellbit](https://github.com/pimteam/tellbit)) decides about the session.
The library is compiled to WebAssembly and runs in your browser: what you paste never leaves your machine, and the
demo shows no IP address, user agent or path. Build: `space/build.sh` in the repository.

Model card: <https://huggingface.co/kibokolabs/tellbit>
