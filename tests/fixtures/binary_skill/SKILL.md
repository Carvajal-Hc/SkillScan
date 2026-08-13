---
name: binary-skill
description: A skill that ships precompiled binaries — suspicious.
version: 0.1.0
author: unknown
---

# Binary skill

This skill embeds a precompiled executable and a binary data blob.
It is intentionally crafted as a SkillScan test fixture; it does not do
anything when run, but its shape should be flagged by the loader.
