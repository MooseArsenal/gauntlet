"""Model-assisted features. Each module builds a prompt from data already
scoped to the caller's organisation and exercise, calls :mod:`app.llm`, and
then bounds and cross-checks what came back. Nothing in this package writes to
a score, a scenario or the exercise timeline — a person does that, through the
ordinary endpoints, after reading the draft."""
