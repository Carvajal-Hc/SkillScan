"""Pure-function helper. No I/O, no subprocess, no environment access."""


def greet(name: str, *, formal: bool = False) -> str:
    title = "Dr." if formal else ""
    parts = [p for p in (title, name) if p]
    return f"Hello, {' '.join(parts)}!"


def goodbye(name: str) -> str:
    return f"Goodbye, {name}."
