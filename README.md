# voprf

A Ristretto255-based verifiable [oblivious pseudo(r)andom function (VOPRF)](https://datatracker.ietf.org/doc/rfc9497/) implementation for Python.

## Installation

To install, just run:

```
$ pip install voprf
```

The package should install with a Rust compiler on version 1.85.1 or above.

## Usage

A basic example is shown below.

```py
import voprf
import secrets

server = voprf.Evaluator(secrets.token_bytes(32))

client, blinded_input = voprf.Client.blind(b"hello!")
blinded_output = server.evaluate(blinded_input)

client.finalize(blinded_output, server.public_key)
```
