//! Experimental single-population, in-memory accounting reference. Not a DP mechanism.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Overflow,
    Exhausted,
    Conflict,
    Missing,
    Transition,
    Frozen,
    OverCap,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    epsilon: u64,
    delta: u64,
}
impl Budget {
    pub const ZERO: Self = Self {
        epsilon: 0,
        delta: 0,
    };
    pub fn new(epsilon: u64, delta: u64) -> Result<Self, Error> {
        if delta >= 1_000_000_000_000_000_000 {
            return Err(Error::Invalid);
        }
        Ok(Self { epsilon, delta })
    }
    pub fn from_decimal(e: &str, d: &str, round_up: bool) -> Result<Self, Error> {
        Self::new(parse(e, 9, round_up)?, parse(d, 18, round_up)?)
    }
    pub fn units(self) -> (u64, u64) {
        (self.epsilon, self.delta)
    }
    fn add(self, b: Self) -> Result<Self, Error> {
        Self::new(
            self.epsilon.checked_add(b.epsilon).ok_or(Error::Overflow)?,
            self.delta.checked_add(b.delta).ok_or(Error::Overflow)?,
        )
    }
    fn sub(self, b: Self) -> Result<Self, Error> {
        Self::new(
            self.epsilon.checked_sub(b.epsilon).ok_or(Error::Invalid)?,
            self.delta.checked_sub(b.delta).ok_or(Error::Invalid)?,
        )
    }
    fn fits(self, b: Self) -> bool {
        self.epsilon <= b.epsilon && self.delta <= b.delta
    }
}
fn parse(s: &str, digits: usize, up: bool) -> Result<u64, Error> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
        || (s.contains('.') && frac.is_empty())
    {
        return Err(Error::Invalid);
    }
    let scale = 10u64.pow(digits as u32);
    let mut n = whole
        .parse::<u64>()
        .map_err(|_| Error::Overflow)?
        .checked_mul(scale)
        .ok_or(Error::Overflow)?;
    for (i, b) in frac.bytes().take(digits).enumerate() {
        n = n
            .checked_add(u64::from(b - b'0') * 10u64.pow((digits - i - 1) as u32))
            .ok_or(Error::Overflow)?;
    }
    if up && frac.bytes().skip(digits).any(|b| b != b'0') {
        n = n.checked_add(1).ok_or(Error::Overflow)?;
    }
    if !up && n == 0 && s.bytes().any(|b| b.is_ascii_digit() && b != b'0') {
        return Err(Error::Invalid);
    }
    Ok(n)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Reserved,
    Running,
    Cancelled,
    Uncertain,
    Committed,
    ChargedUncertain,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub cap: Budget,
    pub config: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Job {
    request: Request,
    state: State,
}
/// Single domain, record/add-remove only. Caller must serialize access and authenticate requests.
pub struct Domain {
    cap: Budget,
    spent: Budget,
    reserved: Budget,
    frozen: bool,
    jobs: BTreeMap<String, Job>,
}
impl Domain {
    pub fn new(cap: Budget) -> Self {
        Self {
            cap,
            spent: Budget::ZERO,
            reserved: Budget::ZERO,
            frozen: false,
            jobs: BTreeMap::new(),
        }
    }
    pub fn totals(&self) -> (Budget, Budget) {
        (self.spent, self.reserved)
    }
    pub fn frozen(&self) -> bool {
        self.frozen
    }
    pub fn invariant(&self) -> bool {
        self.spent
            .add(self.reserved)
            .map(|b| b.fits(self.cap))
            .unwrap_or(false)
    }
    pub fn state(&self, id: &str) -> Result<State, Error> {
        self.jobs.get(id).map(|j| j.state).ok_or(Error::Missing)
    }
    pub fn reserve(&mut self, id: &str, request: Request) -> Result<State, Error> {
        if id.is_empty() || request.config.is_empty() {
            return Err(Error::Invalid);
        }
        if let Some(j) = self.jobs.get(id) {
            return if j.request == request {
                Ok(j.state)
            } else {
                Err(Error::Conflict)
            };
        }
        if self.frozen {
            return Err(Error::Frozen);
        }
        let next = self.reserved.add(request.cap)?;
        if !self.spent.add(next)?.fits(self.cap) {
            return Err(Error::Exhausted);
        }
        self.jobs.insert(
            id.into(),
            Job {
                request,
                state: State::Reserved,
            },
        );
        self.reserved = next;
        Ok(State::Reserved)
    }
    pub fn start(&mut self, id: &str) -> Result<(), Error> {
        if self.frozen {
            return Err(Error::Frozen);
        }
        self.transition(id, State::Reserved, State::Running)
    }
    fn transition(&mut self, id: &str, from: State, to: State) -> Result<(), Error> {
        let j = self.jobs.get_mut(id).ok_or(Error::Missing)?;
        if j.state != from {
            return Err(Error::Transition);
        }
        j.state = to;
        Ok(())
    }
    pub fn cancel(&mut self, id: &str) -> Result<(), Error> {
        let j = self.jobs.get(id).ok_or(Error::Missing)?;
        if j.state != State::Reserved {
            return Err(Error::Transition);
        }
        let next = self.reserved.sub(j.request.cap)?;
        self.transition(id, State::Reserved, State::Cancelled)?;
        self.reserved = next;
        Ok(())
    }
    pub fn uncertain(&mut self, id: &str) -> Result<(), Error> {
        self.transition(id, State::Running, State::Uncertain)
    }
    /// Accounting only: reported bound is trusted input, not validated mechanism evidence.
    pub fn reconcile(&mut self, id: &str, reported: Budget) -> Result<(), Error> {
        let j = self.jobs.get(id).ok_or(Error::Missing)?;
        if j.state != State::Running {
            return Err(Error::Transition);
        }
        if !reported.fits(j.request.cap) {
            self.frozen = true;
            self.transition(id, State::Running, State::Uncertain)?;
            return Err(Error::OverCap);
        }
        self.charge(id, State::Running)
    }
    pub fn charge_uncertain(&mut self, id: &str) -> Result<(), Error> {
        self.charge(id, State::Uncertain)
    }
    fn charge(&mut self, id: &str, from: State) -> Result<(), Error> {
        let j = self.jobs.get(id).ok_or(Error::Missing)?;
        if j.state != from {
            return Err(Error::Transition);
        }
        let spent = self.spent.add(j.request.cap)?;
        let reserved = self.reserved.sub(j.request.cap)?;
        self.transition(
            id,
            from,
            if from == State::Uncertain {
                State::ChargedUncertain
            } else {
                State::Committed
            },
        )?;
        self.spent = spent;
        self.reserved = reserved;
        Ok(())
    }
}
