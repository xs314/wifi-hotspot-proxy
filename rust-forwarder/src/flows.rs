use crate::packet::{RST, Tcp};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::SocketAddrV4,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub client: SocketAddrV4,
    pub target: SocketAddrV4,
}
struct Flow {
    key: Key,
    sequence: u32,
    created: Instant,
    closed: Option<Instant>,
    accepted: bool,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub active: usize,
    pub quarantine: usize,
    pub tracked: usize,
}
pub struct Table {
    forward: HashMap<Key, u16>,
    reverse: HashMap<u16, Flow>,
    next: u32,
    active: usize,
    limit: usize,
}
impl Table {
    pub fn new(limit: usize) -> Self {
        Self {
            forward: HashMap::new(),
            reverse: HashMap::new(),
            next: 20000,
            active: 0,
            limit,
        }
    }
    pub fn incoming(&mut self, packet: Tcp, now: Instant) -> Result<u16> {
        let key = Key {
            client: packet.source,
            target: packet.destination,
        };
        if let Some(alias) = self.forward.get(&key).copied() {
            let flow = self.reverse.get_mut(&alias).expect("consistent maps");
            if !packet.initial_syn() || flow.sequence == packet.sequence {
                if packet.flags & RST != 0 && flow.closed.is_none() {
                    flow.closed = Some(now);
                    self.active -= 1;
                }
                return Ok(alias);
            }
            ensure!(flow.closed.is_some(), "new SYN conflicts with active tuple");
        }
        ensure!(
            packet.initial_syn(),
            "unmapped benchmark stream must start with SYN"
        );
        ensure!(self.active < self.limit, "active flow limit reached");
        let start = self.next;
        while self.reverse.contains_key(&(self.next as u16)) {
            self.next = if self.next >= 60999 {
                20000
            } else {
                self.next + 1
            };
            ensure!(self.next != start, "alias pool exhausted");
        }
        let alias = self.next as u16;
        self.next = if self.next >= 60999 {
            20000
        } else {
            self.next + 1
        };
        self.forward.insert(key, alias);
        self.reverse.insert(
            alias,
            Flow {
                key,
                sequence: packet.sequence,
                created: now,
                closed: None,
                accepted: false,
            },
        );
        self.active += 1;
        Ok(alias)
    }
    pub fn reverse(&self, alias: u16, client_ip: std::net::Ipv4Addr) -> Result<Key> {
        let flow = self
            .reverse
            .get(&alias)
            .ok_or_else(|| anyhow::anyhow!("unknown alias"))?;
        ensure!(*flow.key.client.ip() == client_ip, "alias/client mismatch");
        Ok(flow.key)
    }
    pub fn accept(&mut self, peer: SocketAddrV4) -> Result<(u16, Key)> {
        let flow = self
            .reverse
            .get_mut(&peer.port())
            .ok_or_else(|| anyhow::anyhow!("unmapped relay peer"))?;
        ensure!(
            flow.key.client.ip() == peer.ip() && !flow.accepted && flow.closed.is_none(),
            "invalid relay peer state"
        );
        flow.accepted = true;
        Ok((peer.port(), flow.key))
    }
    pub fn close(&mut self, alias: u16, now: Instant) {
        if let Some(flow) = self.reverse.get_mut(&alias)
            && flow.closed.is_none()
        {
            flow.closed = Some(now);
            self.active -= 1;
        }
    }
    pub fn sweep(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .reverse
            .iter()
            .filter(|(_, flow)| {
                flow.closed
                    .is_some_and(|when| now.duration_since(when) > Duration::from_secs(240))
                    || (!flow.accepted
                        && flow.closed.is_none()
                        && now.duration_since(flow.created) > Duration::from_secs(30))
            })
            .map(|(alias, _)| *alias)
            .collect();
        for alias in expired {
            let flow = self.reverse.remove(&alias).expect("present alias");
            if flow.closed.is_none() {
                self.active -= 1;
            }
            if self.forward.get(&flow.key) == Some(&alias) {
                self.forward.remove(&flow.key);
            }
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            active: self.active,
            quarantine: self.reverse.len() - self.active,
            tracked: self.reverse.len(),
        }
    }
    pub fn clear(&mut self) {
        self.forward.clear();
        self.reverse.clear();
        self.active = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{ACK, SYN, test_packet};
    #[test]
    fn two_phones_same_source_port_receive_distinct_aliases() {
        let mut table = Table::new(8);
        let now = Instant::now();
        let make = |ip: &str| {
            Tcp::parse(&test_packet(
                format!("{ip}:45000").parse().unwrap(),
                "198.18.0.1:443".parse().unwrap(),
                42,
                SYN,
                b"",
            ))
            .unwrap()
        };
        let first = table.incoming(make("192.168.137.47"), now).unwrap();
        let second = table.incoming(make("192.168.137.48"), now).unwrap();
        assert_ne!(first, second);
        assert!(
            table
                .reverse(first, "192.168.137.48".parse().unwrap())
                .is_err()
        );
        assert!(
            table
                .accept(SocketAddrV4::new("192.168.137.48".parse().unwrap(), second))
                .is_ok()
        );
        assert_eq!(table.snapshot().active, 2);
    }
    fn packet(port: u16, sequence: u32, flags: u8) -> Tcp {
        Tcp::parse(&test_packet(
            SocketAddrV4::new("192.168.137.47".parse().unwrap(), port),
            "198.19.255.254:18080".parse().unwrap(),
            sequence,
            flags,
            b"",
        ))
        .unwrap()
    }
    #[test]
    fn closed_quarantine_is_not_active_admission() {
        let mut table = Table::new(1);
        let now = Instant::now();
        for i in 0..2200 {
            let alias = table.incoming(packet(10000 + i, 42, SYN), now).unwrap();
            table.close(alias, now);
        }
        assert_eq!(table.snapshot().active, 0);
        assert_eq!(table.snapshot().quarantine, 2200);
        table.incoming(packet(45000, 43, SYN), now).unwrap();
        assert!(table.incoming(packet(45001, 44, SYN), now).is_err());
        table.sweep(now + Duration::from_secs(241));
        assert_eq!(table.snapshot().tracked, 0);
    }
    #[test]
    fn retransmission_accept_and_late_alias_are_isolated() {
        let mut table = Table::new(4);
        let now = Instant::now();
        let old = table.incoming(packet(45000, 42, SYN), now).unwrap();
        assert_eq!(table.incoming(packet(45000, 42, SYN), now).unwrap(), old);
        assert_eq!(table.incoming(packet(45000, 43, ACK), now).unwrap(), old);
        assert!(
            table
                .accept(SocketAddrV4::new("192.168.137.48".parse().unwrap(), old))
                .is_err()
        );
        table
            .accept(SocketAddrV4::new("192.168.137.47".parse().unwrap(), old))
            .unwrap();
        assert!(
            table
                .accept(SocketAddrV4::new("192.168.137.47".parse().unwrap(), old))
                .is_err()
        );
        table.close(old, now);
        let new = table.incoming(packet(45000, 44, SYN), now).unwrap();
        assert_ne!(old, new);
        assert!(
            table
                .reverse(old, "192.168.137.47".parse().unwrap())
                .is_ok()
        );
        assert!(table.incoming(packet(46000, 10, ACK), now).is_err());
    }
}
