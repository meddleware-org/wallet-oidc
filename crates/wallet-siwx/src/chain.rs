//! Chains and accounts: CAIP-2 chain ids (`sui:testnet`) and CAIP-10 account ids (`sui:testnet:0x...`).
//!
//! [`Chain`] is the one place that knows which chains exist. Adding a chain family (Solana, an EVM chain) is additive: one new
//! [`Chain`] variant, one new arm in [`Chain::adapter`] and one new adapter module; the challenge, the message layout and the
//! verification entry point do not change (docs/DESIGN.md, "Chains").
//!
//! CAIP-2 and CAIP-10 are Final standards of the Chain Agnostic Standards Alliance. For Sui the namespace is `sui` and the references
//! are the network names the Wallet Standard already uses (`sui:mainnet`, `sui:testnet`, `sui:devnet`).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::adapter::ChainAdapter;
use crate::error::VerifyError;
use crate::sui::SuiAdapter;

/// The CAIP-2 namespace of the Sui chains.
const SUI_NAMESPACE: &str = "sui";

/// A Sui network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiNetwork {
    /// The production network (CAIP-2 `sui:mainnet`).
    Mainnet,
    /// The public test network (CAIP-2 `sui:testnet`).
    Testnet,
    /// The development network (CAIP-2 `sui:devnet`).
    Devnet,
}

impl SuiNetwork {
    /// The CAIP-2 reference of the network (the part after the colon).
    pub const fn reference(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }
}

/// A blockchain, identified by its CAIP-2 id.
///
/// `#[non_exhaustive]` so that a new family is not a breaking change for callers that match on it. The type is `Copy` and its text form
/// is the CAIP-2 id, which is also its JSON form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Chain {
    /// A Sui network.
    Sui(SuiNetwork),
}

impl Chain {
    /// The CAIP-2 namespace (the part before the colon): `sui`.
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::Sui(_) => SUI_NAMESPACE,
        }
    }

    /// The CAIP-2 reference (the part after the colon): `mainnet`, `testnet` or `devnet` for Sui.
    pub const fn reference(self) -> &'static str {
        match self {
            Self::Sui(network) => network.reference(),
        }
    }

    /// The name of the chain family as the signed text shows it ("Sui"), so a person reads which kind of account is signing in.
    pub const fn family_name(self) -> &'static str {
        match self {
            Self::Sui(_) => "Sui",
        }
    }

    /// The CAIP-10 account id of `address` on this chain (`<namespace>:<reference>:<address>`). The address is used as given: pass the
    /// canonical form from [`ChainAdapter::canonical_address`].
    pub fn account_id(self, address: &str) -> String {
        format!("{self}:{address}")
    }

    /// The adapter that verifies this chain's signatures.
    ///
    /// A `&'static dyn` rather than an enum of adapters so a chain's code lives in its own module and nothing else has to know its
    /// types; every adapter here is a stateless unit struct, so a static reference costs nothing.
    pub fn adapter(self) -> &'static dyn ChainAdapter {
        match self {
            Self::Sui(_) => &SuiAdapter,
        }
    }
}

impl fmt::Display for Chain {
    /// Writes the CAIP-2 id, `sui:testnet`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.namespace(), self.reference())
    }
}

impl FromStr for Chain {
    /// An id this library does not know is [`VerifyError::UnsupportedChain`].
    type Err = VerifyError;

    /// Reads a CAIP-2 id. Matching is exact (lower case, no spaces): the id is part of the signed text, so there is one spelling.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once(':') {
            Some((SUI_NAMESPACE, "mainnet")) => Ok(Self::Sui(SuiNetwork::Mainnet)),
            Some((SUI_NAMESPACE, "testnet")) => Ok(Self::Sui(SuiNetwork::Testnet)),
            Some((SUI_NAMESPACE, "devnet")) => Ok(Self::Sui(SuiNetwork::Devnet)),
            _ => Err(VerifyError::UnsupportedChain),
        }
    }
}

impl Serialize for Chain {
    /// Writes the CAIP-2 id as a JSON string.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Chain {
    /// Reads a CAIP-2 id from a JSON string; an unknown chain is a deserialisation error, so a stored record for a chain this build does not know is refused.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}
