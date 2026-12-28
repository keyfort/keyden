//! What a request of git's smart HTTP protocol does.
//!
//! <https://git-scm.com/docs/http-protocol> and
//! <https://git-scm.com/docs/gitprotocol-pack>. Only the parts that decide
//! what a request may change are read. Whatever is not understood completely
//! is refused, because the host would act on it all the same.

use serde_json::{json, Value};

/// Largest request that a git service accepts, which limits a push.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;

const FLUSH: &[u8] = b"0000";
const PUSH_BANDS: [(&str, usize); 2] = [("side-band-64k", 65_515), ("side-band", 995)];

/// One of the endpoints that make up the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// `owner/name`, without `.git`.
    pub repo: String,
    pub step: Step,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `GET info/refs`: both a fetch and a push begin by listing refs.
    ListRefs,
    /// `POST git-upload-pack`
    Fetch,
    /// `POST git-receive-pack`
    Push,
}

impl Endpoint {
    /// `None` for anything that is not part of the protocol.
    #[must_use]
    pub fn parse(method: &str, path: &str, query: Option<&str>) -> Option<Self> {
        let mut parts = path.strip_prefix('/')?.splitn(3, '/');
        let (owner, name, rest) = (parts.next()?, parts.next()?, parts.next()?);
        let step = match (method, rest, query) {
            ("GET", "info/refs", Some("service=git-upload-pack" | "service=git-receive-pack")) => {
                Step::ListRefs
            }
            ("POST", "git-upload-pack", None) => Step::Fetch,
            ("POST", "git-receive-pack", None) => Step::Push,
            _ => return None,
        };
        let name = name.strip_suffix(".git").unwrap_or(name);
        let plain = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        (plain(owner) && plain(name)).then(|| Self {
            repo: format!("{owner}/{name}"),
            step,
        })
    }
}

/// One change that a push makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    /// Full name, such as `refs/heads/main`.
    pub name: String,
    /// `None` when the ref does not exist yet.
    pub old: Option<String>,
    /// `None` when the push deletes the ref.
    pub new: Option<String>,
}

impl RefUpdate {
    /// Path that policy matches: `/push/acme/app/heads/main`.
    #[must_use]
    pub fn policy_path(&self, repo: &str) -> String {
        let verb = if self.new.is_some() { "push" } else { "delete" };
        let short = self.name.strip_prefix("refs/").unwrap_or(&self.name);
        format!("/{verb}/{repo}/{short}")
    }

    /// Fields that `when.body` can test and an approver reads.
    #[must_use]
    pub fn fields(&self) -> Value {
        json!({ "ref": self.name, "old": self.old, "new": self.new })
    }
}

/// Path that policy matches for reading a repository.
#[must_use]
pub fn fetch_path(repo: &str) -> String {
    format!("/fetch/{repo}")
}

/// The commands at the start of a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push<'a> {
    pub updates: Vec<RefUpdate>,
    /// The bytes that hold the commands. The pack follows them.
    pub commands: &'a [u8],
    /// How the client wants to hear about the result.
    reply: Reply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Reply {
    /// It reads a status for each ref.
    status: bool,
    /// Bytes that fit into one packet of a side band, if it reads those.
    band: Option<usize>,
}

impl<'a> Push<'a> {
    /// Read the commands of a `git-receive-pack` request.
    ///
    /// # Errors
    /// With the reason, when the host might read the request differently.
    pub fn parse(body: &'a [u8]) -> Result<Self, &'static str> {
        let mut rest = body;
        let mut updates = Vec::new();
        let mut capabilities = "";
        let mut first = true;
        while let Some(line) = next_packet(&mut rest)? {
            let line = std::str::from_utf8(line).map_err(|_| "a push command is not text")?;
            let mut line = line.strip_suffix('\n').unwrap_or(line);
            if line.starts_with("push-cert") {
                return Err("signed pushes are not supported");
            }
            if let Some(commit) = line.strip_prefix("shallow ") {
                object_id(commit)?;
                continue;
            }
            if std::mem::take(&mut first) {
                (line, capabilities) = line.split_once('\0').unwrap_or((line, ""));
            }
            updates.push(command(line)?);
        }
        let capabilities: Vec<&str> = capabilities.split_whitespace().collect();
        if capabilities.contains(&"push-options") {
            // They can change what the host does, so they count as commands.
            while next_packet(&mut rest)?.is_some() {}
        }
        Ok(Self {
            updates,
            commands: &body[..body.len() - rest.len()],
            reply: Reply {
                status: capabilities
                    .iter()
                    .any(|c| matches!(*c, "report-status" | "report-status-v2")),
                band: PUSH_BANDS
                    .iter()
                    .find(|(name, _)| capabilities.contains(name))
                    .map(|(_, size)| *size),
            },
        })
    }

    /// A reply that refuses the push. git shows `message`, and the refs as
    /// rejected.
    #[must_use]
    pub fn refusal(&self, message: &str) -> Vec<u8> {
        if !self.reply.status || self.updates.is_empty() {
            return error_packet(message);
        }
        let mut report = packet(b"unpack ok\n");
        for update in &self.updates {
            let line = format!("ng {} refused by Keyden\n", update.name);
            report.extend(packet(line.as_bytes()));
        }
        report.extend(FLUSH);
        let Some(size) = self.reply.band else {
            return report;
        };
        let mut out = Vec::new();
        let mut send = |band: u8, data: &[u8]| {
            for chunk in data.chunks(size) {
                out.extend(packet(&[&[band], chunk].concat()));
            }
        };
        send(2, format!("{}\n", one_line(message)).as_bytes());
        send(1, &report);
        out.extend(FLUSH);
        out
    }
}

/// A reply that makes git stop and show `message`.
#[must_use]
pub fn error_packet(message: &str) -> Vec<u8> {
    packet(format!("ERR {}\n", one_line(message)).as_bytes())
}

fn one_line(message: &str) -> String {
    message
        .chars()
        .take(1000)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// One packet: its length in hex, then the data.
fn packet(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", data.len() + 4).into_bytes();
    out.extend(data);
    out
}

/// Take the next packet off `rest`. `None` is the flush that ends a list.
fn next_packet<'a>(rest: &mut &'a [u8]) -> Result<Option<&'a [u8]>, &'static str> {
    const CUT: &str = "the push ends in the middle of its commands";
    let digits = rest.get(..4).ok_or(CUT)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err("a push command has no length");
    }
    let length = std::str::from_utf8(digits)
        .ok()
        .and_then(|d| usize::from_str_radix(d, 16).ok())
        .ok_or(CUT)?;
    match length {
        0 => {
            *rest = &rest[4..];
            Ok(None)
        }
        1..=4 => Err("a push command has no content"),
        _ => {
            let data = rest.get(4..length).ok_or(CUT)?;
            *rest = &rest[length..];
            Ok(Some(data))
        }
    }
}

/// `OLD NEW refs/heads/main`
fn command(line: &str) -> Result<RefUpdate, &'static str> {
    let mut parts = line.splitn(3, ' ');
    let mut part = || parts.next().ok_or("a push command is incomplete");
    let (old, new, name) = (part()?, part()?, part()?);
    let update = RefUpdate {
        old: object_id(old)?,
        new: object_id(new)?,
        name: name.to_string(),
    };
    if !is_ref_name(name) {
        return Err("a ref name has characters that Keyden does not accept");
    }
    if update.old.is_none() && update.new.is_none() {
        return Err("a push command changes nothing");
    }
    Ok(update)
}

/// `None` for the id of all zeros, which means that there is no object.
fn object_id(text: &str) -> Result<Option<String>, &'static str> {
    let valid = matches!(text.len(), 40 | 64)
        && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        return Err("a push command has no valid commit id");
    }
    Ok(text.bytes().any(|b| b != b'0').then(|| text.to_string()))
}

/// Stricter than git itself, so that the name means the same in a policy
/// pattern, on a screen, and to the host.
fn is_ref_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("refs/") else {
        return false;
    };
    rest.contains('/')
        && rest.len() <= 200
        && !rest.contains("..")
        && rest.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.ends_with(".lock")
        })
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./+@#=,".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const ZERO: &str = "0000000000000000000000000000000000000000";

    fn push(lines: &[String], pack: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = lines.iter().flat_map(|l| packet(l.as_bytes())).collect();
        out.extend(FLUSH);
        out.extend(pack);
        out
    }

    #[test]
    fn only_the_protocol_is_accepted() {
        fn step(method: &str, path: &str, query: Option<&str>) -> Option<Step> {
            Endpoint::parse(method, path, query).map(|e| e.step)
        }
        for repo in ["/acme/app", "/acme/app.git"] {
            let refs = format!("{repo}/info/refs");
            let parsed = Endpoint::parse("GET", &refs, Some("service=git-upload-pack")).unwrap();
            assert_eq!(parsed.repo, "acme/app");
            assert_eq!(
                step("GET", &refs, Some("service=git-receive-pack")),
                Some(Step::ListRefs)
            );
        }
        assert_eq!(
            step("POST", "/acme/app/git-receive-pack", None),
            Some(Step::Push)
        );
        for (method, path, query) in [
            ("GET", "/acme/app/info/refs", None),
            (
                "GET",
                "/acme/app/info/refs",
                Some("service=git-upload-pack&x=1"),
            ),
            ("POST", "/acme/app/git-receive-pack", Some("x=1")),
            ("POST", "/acme/app/info/lfs/objects/batch", None),
            ("GET", "/acme/app/settings", None),
            ("POST", "/acme/git-receive-pack", None),
            ("POST", "/ac%6de/app/git-receive-pack", None),
            ("POST", "/a/b/c/git-receive-pack", None),
        ] {
            assert_eq!(step(method, path, query), None, "{method} {path} {query:?}");
        }
    }

    #[test]
    fn a_push_says_what_it_changes_and_the_pack_is_not_a_command() {
        let caps = "report-status side-band-64k agent=git/2.49";
        let line = format!("{A} {B} refs/heads/main\0 {caps}\n");
        let body = push(&[line], b"PACK...");
        let parsed = Push::parse(&body).unwrap();
        assert_eq!(parsed.updates.len(), 1);
        assert_eq!(
            parsed.updates[0].policy_path("acme/app"),
            "/push/acme/app/heads/main"
        );
        assert!(body.starts_with(parsed.commands));
        assert!(!parsed.commands.ends_with(b"PACK..."));

        let delete = push(&[format!("{A} {ZERO} refs/tags/v1\0")], b"");
        assert_eq!(
            Push::parse(&delete).unwrap().updates[0].policy_path("acme/app"),
            "/delete/acme/app/tags/v1"
        );
        assert!(Push::parse(FLUSH).unwrap().updates.is_empty());
    }

    #[test]
    fn every_command_is_seen() {
        let body = push(
            &[
                format!("shallow {A}"),
                format!("{A} {B} refs/heads/a\0report-status\n"),
                format!("{A} {ZERO} refs/heads/main\n"),
            ],
            b"",
        );
        let names: Vec<_> = Push::parse(&body)
            .unwrap()
            .updates
            .into_iter()
            .map(|u| u.name)
            .collect();
        assert_eq!(names, ["refs/heads/a", "refs/heads/main"]);
    }

    #[test]
    fn push_options_count_as_commands() {
        let mut body = push(&[format!("{A} {B} refs/heads/a\0push-options")], b"");
        body.extend(packet(b"ci.skip"));
        body.extend(FLUSH);
        body.extend(b"PACK");
        let parsed = Push::parse(&body).unwrap();
        assert!(parsed.commands.ends_with(b"ci.skip0000"));
    }

    #[test]
    fn a_push_that_is_not_clear_is_refused() {
        let one = |line: String| push(&[line], b"PACK");
        for body in [
            b"".to_vec(),
            b"00".to_vec(),
            b"zzzz".to_vec(),
            b"0004".to_vec(),
            b"00ff1111".to_vec(),
            one(format!("{A} {B}")),
            one(format!("{A} {B} main")),
            one(format!("{A} {B} refs/heads/../x")),
            one(format!("{A} {B} refs/heads/a b")),
            one(format!("{A} {B} refs/heads/a\u{202e}b")),
            one(format!("{A} {B} refs/heads/a*")),
            one(format!("{A} {B} refs//a")),
            one(format!("{ZERO} {ZERO} refs/heads/a")),
            one(format!("{} {B} refs/heads/a", A.replace('1', "A"))),
            one("push-cert\0".to_string()),
            // The list never ends.
            packet(format!("{A} {B} refs/heads/a").as_bytes()),
        ] {
            assert!(
                Push::parse(&body).is_err(),
                "{:?}",
                String::from_utf8_lossy(&body)
            );
        }
    }

    #[test]
    fn refusals_have_the_form_that_git_reads() {
        let of = |caps: &str| {
            let body = push(&[format!("{A} {B} refs/heads/a\0{caps}")], b"");
            let reply = Push::parse(&body).unwrap().refusal("not\nallowed");
            String::from_utf8(reply).unwrap()
        };
        let banded = of("report-status side-band-64k");
        assert!(banded.contains("\u{2}not allowed\n"));
        assert!(banded.contains("ng refs/heads/a refused by Keyden"));
        assert!(banded.ends_with("0000"));
        assert!(of("report-status").starts_with("000eunpack ok\n"));
        assert_eq!(of(""), "0014ERR not allowed\n");
    }
}
