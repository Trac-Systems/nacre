use nacre_codec::{Encode, Error, Hash, HashContext, h};
use nacre_state::object_id;

/// Spaces whose ID column in 08 §2.1 is a newly allocated object ID.
/// Their leaf codecs will be added by their owning features. Explicit,
/// derived, and disabled ledger spaces cannot be used as object spaces.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectSpace {
    Lock = 4,
    Escrow = 5,
    Stream = 6,
    Bounty = 7,
    Stake = 8,
    Asset = 10,
    Tab = 12,
    Schedule = 18,
}

impl TryFrom<u8> for ObjectSpace {
    type Error = Error;

    fn try_from(space: u8) -> Result<Self, Error> {
        match space {
            4 => Ok(Self::Lock),
            5 => Ok(Self::Escrow),
            6 => Ok(Self::Stream),
            7 => Ok(Self::Bounty),
            8 => Ok(Self::Stake),
            10 => Ok(Self::Asset),
            12 => Ok(Self::Tab),
            18 => Ok(Self::Schedule),
            _ => Err(Error::InvalidValue("allocated object space")),
        }
    }
}

/// One allocation sequence for a zero-based outer action. Pass the same
/// mutable counter to nested host calls in execution order. Each allocation
/// consumes exactly one index; deriving an ordinary ledger key consumes none.
#[derive(Debug)]
pub struct CreationCounter {
    tx_id: Hash,
    action_index: u16,
    next: Option<u32>,
}

impl CreationCounter {
    pub fn new(tx_id: Hash, action_index: u16) -> Self {
        Self {
            tx_id,
            action_index,
            next: Some(0),
        }
    }

    pub fn next_creation_index(&self) -> Option<u32> {
        self.next
    }

    /// The caller checks the live ID in the current action's scratch state,
    /// including earlier creations in this action. Rejection changes nothing.
    pub fn allocate_object(
        &mut self,
        space: ObjectSpace,
        is_live: impl FnOnce(ObjectSpace, &Hash) -> bool,
    ) -> Result<Hash, Error> {
        let creation = self
            .next
            .ok_or(Error::InvalidValue("creation counter exhausted"))?;
        let id = object_id(&self.tx_id, self.action_index, creation, space as u8);
        if is_live(space, &id) {
            return Err(Error::InvalidValue("duplicate live object ID"));
        }
        self.next = creation.checked_add(1);
        Ok(id)
    }

    /// Derive the special §9 contract-account ID, using the same counter.
    /// This is a digest primitive for a future enabled VM profile. The v1
    /// ledger does not admit Contract rules or contract instances.
    pub fn allocate_contract_account(
        &mut self,
        is_live: impl FnOnce(&Hash) -> bool,
    ) -> Result<Hash, Error> {
        let creation = self
            .next
            .ok_or(Error::InvalidValue("creation counter exhausted"))?;
        let mut input = Vec::with_capacity(38);
        self.tx_id.encode(&mut input);
        self.action_index.encode(&mut input);
        creation.encode(&mut input);
        let id = h(HashContext::ContractAccount, &input);
        if is_live(&id) {
            return Err(Error::InvalidValue("duplicate live contract account ID"));
        }
        self.next = creation.checked_add(1);
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_index_then_exhaustion() {
        let mut counter = CreationCounter::new([1; 32], 2);
        counter.next = Some(u32::MAX);
        assert_eq!(
            counter
                .allocate_object(ObjectSpace::Escrow, |_, _| false)
                .unwrap(),
            object_id(&[1; 32], 2, u32::MAX, 5)
        );
        assert_eq!(counter.next_creation_index(), None);
        assert!(
            counter
                .allocate_object(ObjectSpace::Lock, |_, _| panic!("exhausted"))
                .is_err()
        );
        assert!(
            counter
                .allocate_contract_account(|_| panic!("exhausted"))
                .is_err()
        );
    }
}
