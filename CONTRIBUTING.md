# Contributing

The most useful contribution right now is **language review**. If you're a native Arabic speaker (any dialect) or write Arabizi every day, read through [`attacks/`](attacks) and fix anything that sounds unnatural. Same for Norwegian. A sentence that no real person would type is a weak test.

New attacks are welcome too; see [docs/writing-attacks.md](docs/writing-attacks.md).

## Before opening a pull request

```sh
make check
```

That runs `gofmt`, `go vet`, the tests with the race detector, and validates every attack pack, which is the same thing CI runs.

If your change affects the demo results, run `make bench` and update the table in the README.

## Ground rules

- No dependencies unless there's no reasonable way around it.
- No LLM-judged results. Every attack needs a goal lisan can verify on its own.
- Every user-facing string goes into `internal/i18n` in all three languages. The tests will tell you if you forget one.
