use crate::{Decode, Encode, Error, HashContext, Reader, hash_object};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use std::fmt;

/// Networks with specified human-readable account addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Mainnet,
    Testnet,
    Devnet,
    /// A private network (ID 4 and above). Its addresses use HRP `pnacre`
    /// and do not carry the network ID; signatures bind it through Net (00).
    Private(PrivateNetworkId),
}

/// A network ID of at least 4, the range 00 leaves to private networks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivateNetworkId(u32);

impl PrivateNetworkId {
    pub const fn new(id: u32) -> Option<Self> {
        if id >= 4 { Some(Self(id)) } else { None }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Network {
    /// The network for a numeric ID: 1-3 are the fixed networks, 4 and above
    /// private, 0 is not a network.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            0 => None,
            1 => Some(Self::Mainnet),
            2 => Some(Self::Testnet),
            3 => Some(Self::Devnet),
            _ => match PrivateNetworkId::new(id) {
                Some(private) => Some(Self::Private(private)),
                None => None,
            },
        }
    }

    pub const fn id(self) -> u32 {
        match self {
            Self::Mainnet => 1,
            Self::Testnet => 2,
            Self::Devnet => 3,
            Self::Private(id) => id.get(),
        }
    }

    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "nacre",
            Self::Testnet => "tnacre",
            Self::Devnet => "dnacre",
            Self::Private(_) => "pnacre",
        }
    }

    fn bech32_hrp(self) -> Hrp {
        // All four network HRPs are valid ASCII Bech32 HRPs.
        Hrp::parse_unchecked(self.hrp())
    }
}

/// Invalid human-readable account address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressError {
    InvalidBech32m,
    WrongHrp,
    WrongLength,
    NonZeroPadding,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidBech32m => "invalid Bech32m address",
            Self::WrongHrp => "address HRP does not match expected network",
            Self::WrongLength => "address must contain exactly 32 bytes",
            Self::NonZeroPadding => "address has non-zero padding bits",
        })
    }
}

impl std::error::Error for AddressError {}

/// A 32-byte account identifier, encoded in NBE without a length prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AccountId(pub [u8; 32]);

impl AccountId {
    /// Derive the account ID from the canonical initial authorization rule.
    pub fn from_initial_rule<T: Encode + ?Sized>(rule: &T) -> Self {
        Self(hash_object(HashContext::Account, rule))
    }

    /// Encode a lowercase Bech32m address for the requested network.
    pub fn to_address(self, network: Network) -> Result<String, bech32::EncodeError> {
        bech32::encode::<Bech32m>(network.bech32_hrp(), &self.0)
    }

    /// Decode Bech32m for the expected network. Uniform uppercase is accepted
    /// as permitted by Bech32; mixed case is invalid.
    pub fn from_address(address: &str, network: Network) -> Result<Self, AddressError> {
        const DATA_SYMBOLS: usize = (32usize * 8).div_ceil(5);
        // No valid account address can exceed the Bech32 maximum length.
        if address.len() > 90 {
            return Err(AddressError::WrongLength);
        }
        let checked =
            CheckedHrpstring::new::<Bech32m>(address).map_err(|_| AddressError::InvalidBech32m)?;
        if checked.hrp() != network.bech32_hrp() {
            return Err(AddressError::WrongHrp);
        }
        if checked.data_part_ascii_no_checksum().len() != DATA_SYMBOLS {
            return Err(AddressError::WrongLength);
        }

        // 256 bits require 52 five-bit symbols, the last with four zero bits.
        if checked
            .fe32_iter()
            .last()
            .is_some_and(|symbol| symbol.to_u8() & 0x0f != 0)
        {
            return Err(AddressError::NonZeroPadding);
        }
        let mut id = [0; 32];
        for (byte, decoded) in id.iter_mut().zip(checked.byte_iter()) {
            *byte = decoded;
        }
        Ok(Self(id))
    }
}

impl Encode for AccountId {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}

impl Decode for AccountId {
    const MIN_ENCODED_LEN: usize = 32;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(Decode::decode(reader)?))
    }
}
