# `nymize serve --stdio`

A long-running detector for other programs: an editor plugin, a proxy, a
chat client. It reports where sensitive values are; your program decides
what to do with them.

```sh
nymize serve --stdio
```

Write one JSON object per line to its stdin and read one line back for
each, in the same order. It exits with 0 when stdin closes.

```
→ {"id":1,"texts":["jo@initech.io wrote","nothing here"]}
← {"id":1,"findings":[[{"start":0,"end":13,"kind":"EMAIL"}],[]]}
```

## Request

| Field | |
|---|---|
| `id` | An integer, returned in the reply. |
| `texts` | An array of strings. Each is scanned on its own. |

Other fields are ignored. A request must be on one line (JSON writes line
breaks in a text as `\n`), and the whole line is held in memory.

## Reply

`findings` has one list per text, in order. Each finding has:

| Field | |
|---|---|
| `start`, `end` | Byte offsets in the text as UTF-8, `end` exclusive, always on character boundaries. In JavaScript, Java or C#, where strings are UTF-16, convert them, or slice the encoded bytes. |
| `kind` | The placeholder label of the rule: `EMAIL`, `OPENAI_KEY`, or your own rule's `placeholder`. Matches `[A-Z][A-Z0-9_]*`, at most 32 characters. |

Findings are sorted by `start` and never overlap. Only values that
`nymize` would replace with the same configuration are listed, not those it
only warns about. The whole value is listed, also where `nymize` keeps part
of it (the domain of a Gmail address, the network of a private IP address).

## Errors

A bad request gets an error, and the next line is read as usual:

```
← {"id":7,"error":"\"texts\" must be an array of valid strings"}
```

`id` is `null` if the request has no integer `id` or is not a JSON object.
An empty line is a bad request too. Messages never quote the request.

If `nymize` cannot start, for example because of an error in a config
file, it writes the reason to stderr and exits with its
usual [exit codes](../README.md#quick-start) before any reply.

## Placeholders in the text

Placeholders such as `<EMAIL_1>` or `<EMAIL_7f3a1c>` are never reported:
capital letters, digits and `_`, then `_` and 1 to 12 digits or
lowercase hex digits, in angle brackets. If a finding contains one, the
parts before and after it are reported separately. A longer suffix is not
taken for a placeholder, because it could be a card number or a key.

## Configuration

The configuration is that of the directory `nymize` starts in, as for the
other commands ([config.md](config.md)), and the global options work:
`--level`, `--client agent`, `--config FILE`, `--path-hint`. Rules are loaded
once at start; restart it after changing the configuration.

## Privacy

It never opens the vault or its key, and writes no files. Replies, errors
and stderr hold no values from the texts. Offsets do reveal where a value
is and how long it is.

Speed: [performance.md](performance.md#nymize-serve).
