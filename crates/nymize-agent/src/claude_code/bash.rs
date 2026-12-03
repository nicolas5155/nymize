//! Shell commands that tend to print secrets. A heuristic: it decides when
//! to ask first. The output of every command is redacted either way, and
//! the Claude Code sandbox is the real boundary.

/// Commands that read file contents.
const READERS: &[&str] = &[
    "cat", "tac", "less", "more", "head", "tail", "bat", "batcat", "nl", "strings", "xxd", "od",
    "hexdump", "grep", "egrep", "fgrep", "rg", "ag", "awk", "gawk", "sed", "cut", "sort", "uniq",
    "base64", "source", ".", "jq", "yq", "openssl", "diff", "column", "paste",
];

/// Words skipped before the command name.
const PREFIXES: &[&str] = &[
    "sudo", "doas", "command", "builtin", "exec", "nohup", "time",
];

/// Why `cmd` may print secrets, if it may (completes "this command …").
pub fn risky_command(cmd: &str) -> Option<String> {
    for seg in segments(cmd) {
        if let Some(why) = risky_segment(&seg) {
            return Some(why);
        }
    }
    None
}

/// Splits at `|`, `;`, `&`, newlines, `(`, `)`, backticks and `$(`, then
/// into words with simple quote removal.
fn segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segs = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();
    let flush = |word: &mut String, cur: &mut Vec<String>| {
        if !word.is_empty() {
            cur.push(std::mem::take(word));
        }
    };
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => {
                    if let Some(n) = chars.next() {
                        word.push(n);
                    }
                }
                '|' | ';' | '&' | '\n' | '(' | ')' | '`' => {
                    flush(&mut word, &mut cur);
                    if !cur.is_empty() {
                        segs.push(std::mem::take(&mut cur));
                    }
                }
                '$' if chars.peek() == Some(&'(') => {}
                '<' | '>' => {
                    flush(&mut word, &mut cur);
                    cur.push(c.to_string());
                }
                c if c.is_whitespace() => flush(&mut word, &mut cur),
                c => word.push(c),
            },
        }
    }
    flush(&mut word, &mut cur);
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// File names that usually hold secrets.
fn secret_file(word: &str) -> bool {
    if word.starts_with("/proc/") && word.ends_with("/environ") {
        return true;
    }
    let name = base(word).to_ascii_lowercase();
    if name.ends_with(".pub") {
        return false;
    }
    if name.ends_with(".env") && name != "example.env" && name != "sample.env" {
        return true;
    }
    if name.starts_with(".env.") {
        return !matches!(
            name.as_str(),
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | ".env.defaults"
        );
    }
    let exact = [
        ".npmrc",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        "credentials",
        "credentials.json",
        ".pgpass",
        "secrets.yaml",
        "secrets.yml",
        "secrets.json",
    ];
    let ends = [".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore"];
    let starts = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    exact.contains(&name.as_str())
        || ends.iter().any(|e| name.ends_with(e))
        || starts.iter().any(|s| name.starts_with(s))
}

fn risky_segment(words: &[String]) -> Option<String> {
    // Skip `VAR=value` assignments and wrappers like sudo.
    let mut i = 0;
    while i < words.len()
        && (PREFIXES.contains(&words[i].as_str())
            || (words[i].contains('=') && !words[i].starts_with('-') && !words[i].starts_with('=')))
    {
        i += 1;
    }
    let words = &words[i..];
    let first = words.first()?;
    let name = base(first);
    let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
    let has = |w: &str| args.contains(&w);
    let operands = || args.iter().filter(|a| !a.starts_with('-'));

    match name {
        "printenv" => return Some("prints environment variables".into()),
        "env" if operands().all(|a| a.contains('=')) => {
            return Some("prints environment variables".into());
        }
        "export" | "declare" | "typeset"
            if args.is_empty() || args.iter().all(|a| a.starts_with('-')) =>
        {
            return Some("prints environment variables".into());
        }
        "set" if args.is_empty() => return Some("prints shell variables".into()),
        "history" => return Some("prints shell history".into()),
        "kubectl" | "oc" if args.iter().any(|a| a.starts_with("secret")) => {
            return Some("reads Kubernetes secrets".into());
        }
        "aws" if has("configure") && (has("export-credentials") || has("get")) => {
            return Some("prints AWS credentials".into());
        }
        "gcloud"
            if args
                .iter()
                .any(|a| a.starts_with("print-") && a.ends_with("-token")) =>
        {
            return Some("prints a Google Cloud token".into());
        }
        "az" if has("get-access-token") => return Some("prints an Azure token".into()),
        "gh" if has("auth") && has("token") => return Some("prints a GitHub token".into()),
        "docker" | "podman" if has("inspect") => {
            return Some("may print container environment variables".into());
        }
        "security"
            if args
                .iter()
                .any(|a| a.starts_with("find-") && a.ends_with("-password")) =>
        {
            return Some("reads the keychain".into());
        }
        "op" if has("read") || has("item") => return Some("reads a 1Password secret".into()),
        "vault" if has("read") || (has("kv") && has("get")) => {
            return Some("reads a Vault secret".into());
        }
        _ => {}
    }

    let reader = READERS.contains(&name);
    let mut prev = "";
    for w in words[1..].iter() {
        if (reader || prev == "<") && secret_file(w) {
            return Some(format!("reads {}", base(w)));
        }
        prev = w;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::risky_command;

    #[test]
    fn risky() {
        for (cmd, why) in [
            ("env", "prints environment variables"),
            ("env | grep KEY", "prints environment variables"),
            ("printenv HOME", "prints environment variables"),
            ("export -p", "prints environment variables"),
            ("set", "prints shell variables"),
            ("history | tail", "prints shell history"),
            ("cat .env", "reads .env"),
            ("cat app/.env.local", "reads .env.local"),
            ("cat app.env", "reads app.env"),
            ("sudo cat /root/.ssh/id_ed25519", "reads id_ed25519"),
            ("tail -n 5 ~/.aws/credentials", "reads credentials"),
            ("grep -r token ~/.npmrc", "reads .npmrc"),
            ("wc -l < server.key", "reads server.key"),
            ("echo $(cat secret.pem)", "reads secret.pem"),
            ("ls && head -c 100 cert.p12", "reads cert.p12"),
            ("kubectl get secret db -o yaml", "reads Kubernetes secrets"),
            ("aws configure export-credentials", "prints AWS credentials"),
            (
                "gcloud auth print-access-token",
                "prints a Google Cloud token",
            ),
            ("gh auth token", "prints a GitHub token"),
            (
                "docker inspect web",
                "may print container environment variables",
            ),
            ("cat /proc/1/environ", "reads environ"),
            ("FOO=1 cat \"my dir/.env\"", "reads .env"),
        ] {
            assert_eq!(risky_command(cmd).as_deref(), Some(why), "{cmd}");
        }
    }

    #[test]
    fn harmless() {
        for cmd in [
            "ls -la",
            "cat README.md",
            "cat .env.example",
            "cat ~/.ssh/id_ed25519.pub",
            "env FOO=1 cargo test",
            "export PATH=$PATH:/x",
            "git log --oneline",
            "ls .env",
            "cp .env.example .env",
            "kubectl get pods",
            "aws s3 ls",
            "echo 'cat .env'",
            "set -euo pipefail",
            "rg TODO src",
        ] {
            assert_eq!(risky_command(cmd), None, "{cmd}");
        }
    }
}
