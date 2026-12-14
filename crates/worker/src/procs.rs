//! Finding and killing a worker's descendants, including those that left its process group.

use std::process::Command;

use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;

/// One process-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub start: String,
}

/// The process table, or `None` when `ps` is unavailable or fails.
pub(crate) fn snapshot() -> Option<Vec<Proc>> {
    let ps = ["/bin/ps", "/usr/bin/ps"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())?;
    let out = Command::new(ps)
        .args(["-A", "-o", "pid=,ppid=,lstart="])
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let pid = parts.next()?.parse().ok()?;
                let ppid = parts.next()?.parse().ok()?;
                let start = parts.collect::<Vec<_>>().join(" ");
                Some(Proc { pid, ppid, start })
            })
            .collect(),
    )
}

/// Every descendant of `root` (not `root` itself) in `procs`.
pub(crate) fn descendants(procs: &[Proc], root: i32) -> Vec<Proc> {
    let mut out: Vec<Proc> = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for p in procs.iter().filter(|p| p.ppid == parent && p.pid != root) {
            if !out.iter().any(|q| q.pid == p.pid) {
                out.push(p.clone());
                frontier.push(p.pid);
            }
        }
    }
    out
}

pub(crate) fn kill_tree(root: i32, tracked: &[Proc]) -> usize {
    let mut targets: Vec<Proc> = Vec::new();
    if let Some(table) = snapshot() {
        if root > 0 {
            targets.extend(descendants(&table, root));
        }
        for t in tracked {
            if table.iter().any(|p| p.pid == t.pid && p.start == t.start)
                && !targets.iter().any(|q| q.pid == t.pid)
            {
                targets.push(t.clone());
            }
        }
    }
    let mut n = 0;
    for t in &targets {
        if t.pid > 1 && kill(Pid::from_raw(t.pid), Signal::SIGKILL).is_ok() {
            n += 1;
        }
    }
    if root > 0 {
        let _ = killpg(Pid::from_raw(root), Signal::SIGKILL);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: i32, ppid: i32) -> Proc {
        Proc {
            pid,
            ppid,
            start: "t".into(),
        }
    }

    #[test]
    fn descendants_follow_parentage() {
        let table = vec![p(1, 0), p(10, 1), p(11, 10), p(12, 11), p(13, 10), p(20, 1)];
        let mut d: Vec<i32> = descendants(&table, 10).iter().map(|p| p.pid).collect();
        d.sort();
        assert_eq!(d, vec![11, 12, 13]);
        assert!(descendants(&table, 20).is_empty());
    }

    #[test]
    fn snapshot_sees_this_process() {
        let Some(table) = snapshot() else {
            println!("SKIPPED snapshot_sees_this_process: no ps");
            return;
        };
        let me = std::process::id() as i32;
        assert!(table.iter().any(|p| p.pid == me && !p.start.is_empty()));
    }
}
