---
name: greeter
description: A friendly greeter that returns a formatted string.
version: 0.1.0
author: skillscan-tests
capabilities:
  network: {enabled: false}
  files: {read: false, write: false}
  commands: {enabled: false}
  env: {enabled: false}
---

# Greeter

A self-contained helper. It does not touch the network, the filesystem,
the environment, or any subprocess — and says so explicitly in its
capability manifest. Layer 6 should stay silent.

## Usage

```python
from greeter import greet
print(greet("Ada"))
```
