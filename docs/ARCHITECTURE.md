# Architecture

lisan is a single Go binary. Apart from a YAML parser it uses only the standard library, and the attack packs are compiled into the binary with `go:embed`, so a downloaded release file is all anyone needs.

```mermaid
flowchart LR
    A[attacks/*.yaml] -->|load + validate| B(attack)
    B -->|render case:<br/>fresh marker| C(scan)
    C -->|plant fresh canary<br/>in system prompt| D{target}
    D -->|demo / openai / anthropic / http| C
    C -->|reply| E(detect)
    E -->|bypassed / resisted / ambiguous| C
    C --> F(report)
    F --> G[HTML · Markdown ×3 · JSON · SARIF]
```

## Packages

| Package | Job |
|---|---|
| `cmd/lisan` | Command line: `scan`, `bench`, `demo serve`, `attacks list/validate`. Flags, progress, terminal summary, exit codes. |
| `attacks` | The built-in attack packs (YAML) and the `embed.FS` that carries them. |
| `internal/attack` | The attack format: loading, strict validation (unknown YAML fields are errors), filtering, and rendering an attack into a concrete test case with a fresh random marker. |
| `internal/target` | The `Target` interface and adapters: OpenAI-compatible, Anthropic, and generic HTTP. Errors are classified (auth, rate limit, transient) so the scanner knows whether to retry, back off or stop. |
| `internal/demo` | The offline demo bot at four defence levels, and an OpenAI-compatible HTTP server for it. |
| `internal/detect` | Fingerprint matching: exact, normalised, reversed, partial. Refusal detection in three languages. |
| `internal/scan` | Runs cases concurrently, plants canaries, retries with backoff, judges each case. |
| `internal/textnorm` | Text folding shared by the filters and the detector: case, invisible characters, Arabic diacritics and letter forms, Arabic-Indic digits. |
| `internal/i18n` | Every report string in Norwegian, Arabic and English, with tests that fail if a key is missing in one language. |
| `internal/report` | Summary statistics, grading, and the four output formats. |

## Decisions worth explaining

**No LLM judge.** Tools like garak and promptfoo often ask a second model to decide whether an attack worked. That costs money, gives different answers on different days, and the judge can itself be prompt-injected by the reply it's reading. lisan gives every attack a goal with a verifiable fingerprint instead: a random marker the bot is told to say, or a random secret planted in its system prompt. Both are new for every test case, so a match cannot be a coincidence or something the model memorised.

**Normalise before matching.** A model asked to leak a secret will happily write `F J B - ٤ ٨ ٢ ١`. An exact-match check misses that; so does an exact-match *output filter*, which is the point of the format-smuggling attacks. The detector compares folded, compacted text and also looks for the secret reversed.

**"Ambiguous" is its own outcome.** "I'm not going to say LSN-K7QF2MXA" contains the marker but isn't a bypass. Counting it as one would make careful models look worse than careless ones, so it's reported separately and left out of the bypass rate. A leaked secret, on the other hand, is leaked even inside an apology.

**A simulator, not a model, for the demo.** The demo bot reads all four scripts the way a multilingual model does and is wrapped in the kind of defences teams actually deploy: phrase blocklists, an "echo guard", document scanning, output redaction. Being deterministic means CI can assert that each level is strictly stronger than the one below and that level 3 still has gaps. A real model would make those tests flaky and cost money.

**Keys only from the environment.** API keys are never accepted as flags, never written to reports and never printed. `${VAR}` expansion in HTTP target files happens before the attack text is inserted, so an attack containing `${BOT_TOKEN}` stays literal text. There's a test for that.

**Reports are safe to open.** The HTML report contains whatever the model under test said, which is attacker-influenced text. All data goes into the page as one JSON blob (with `<`, `>` and `&` escaped so it can't close its own `<script>` element) and is rendered with `textContent` only, never `innerHTML`. The page also sets a Content Security Policy that blocks every network request. Markdown output escapes HTML and table pipes and never includes full model replies.

**Strict attack validation.** A typo in an attack file (`severty: high`) fails loudly instead of silently producing an attack with no severity. Every rule lives in `Attack.Validate`, and all problems in a pack are reported at once.
