---
description: Explains redact placeholders such as <EMAIL_1> or <PASSWORD_2>, why redact blocked a prompt, a file read or a command, and how the user can allow or safe-list a value. Use when output contains such placeholders, when a redact message appears, or when the user asks about redact.
---

# Working with redact

redact runs on this machine and replaces sensitive values (secrets, keys,
personal data, internal terms) before you see them: in the user's prompts,
in files mentioned with `@`, and in the output of every tool.

## Placeholders

- A placeholder looks like `<LABEL_N>`, for example `<EMAIL_1>`,
  `<PASSWORD_2>`, `<AWS_SECRET_ACCESS_KEY_1>`. Sometimes only part of a value
  is replaced: `sk-proj-<OPENAI_KEY_1>`, `<EMAIL_1>@gmail.com`,
  `10.0.1.<IP_1>`.
- The same value always has the same placeholder within the project, so
  placeholders can be compared: two `<PASSWORD_1>` are the same password.
- Copy placeholders exactly when you refer to them. Never guess, invent or
  reconstruct the original value, and never ask the user to paste it.
- If you write a placeholder into a file or command, it stays a placeholder:
  it is not turned back into the real value. Tell the user when a file you
  wrote needs the real value filled in, or use an environment variable or
  secret store reference instead.
- Do not run `redact unredact` yourself. It restores real values; that is
  for the user, outside this conversation.

## When redact blocks something

- **A prompt**: the user sees why and gets a cleaned copy (clipboard and a
  file). They can paste the cleaned copy, or resubmit the original with
  `redact:allow ` in front. `redact:allow-always ` also stops flagging those
  values. Prompts with private keys or cloud credentials cannot be sent as-is.
- **A file read**: the file contains values that must never reach the model
  (for example a private key). Do not try to read it another way; ask the
  user for the specific non-secret information you need.
- Never suggest that the user print a protected value into this session,
  for example with `! cat FILE`: output of `!` commands is added to the
  conversation as-is and may not be redacted. Suggest they look at it in
  their own terminal instead.
- **A shell command** (for example `env` or `cat .env`): the user is asked
  first. If they allow it, the output is redacted.
- **A turn stopped by redact** ("tool output still contains …"): a value got
  through. The user should `/rewind` to before that tool call.

## Commands for the user

Suggest these; they run in the user's terminal:

- `redact explain --file FILE` or `redact explain 'TEXT'`: why a value was
  or was not detected (rule, layer, level, action).
- `redact scan FILE`: list findings without changing anything.
- `redact rules add`: add a rule for an internal token format.
- `redact config show`: the effective configuration and where each setting
  comes from.
- `redact trust`: allow the project's `.redact.toml` to weaken protection
  (safe lists, disabled rules, lower levels).
- `redact setup claude-code`: add deny rules so Claude cannot read files
  like `.env` or private keys directly.
- `redact unredact FILE`: put the original values back into text that
  contains placeholders (for example a reply copied out of this session).
