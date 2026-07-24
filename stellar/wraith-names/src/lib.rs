#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, Bytes, BytesN,
    Env, String, Vec,
};

pub const WRAITH_NAMES_DOMAIN: &[u8] = b"wraith-names:v1";

const MIN_LABEL_LEN: usize = 3;
const MAX_NAME_LEN: usize = 32;

/// Storage keys.
#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    /// Maps name hash (BytesN<32>) to NameEntry.
    Name(BytesN<32>),
    /// Reverse lookup: meta-address hash (BytesN<32>) to name string.
    Reverse(BytesN<32>),
    /// Replay protection for signed on-behalf calls.
    Replay(BytesN<32>),
    /// Guardian config for a name.
    Guardians(BytesN<32>),
    /// Pending recovery proposal for a name.
    Recovery(BytesN<32>),
}

/// A registered name entry.
#[contracttype]
#[derive(Clone)]
pub struct NameEntry {
    pub name: String,
    pub stealth_meta_address: Bytes,
    pub owner: Address,
    /// For a subdomain (`sub.parent`), the name hash of the parent label.
    /// `None` for a flat top-level name.
    pub parent: Option<BytesN<32>>,
}

/// Guardian configuration for a name.
#[contracttype]
#[derive(Clone)]
pub struct GuardianConfig {
    pub guardians: Vec<Address>,
    pub threshold: u32,
}

/// A pending recovery proposal.
#[contracttype]
#[derive(Clone)]
pub struct RecoveryProposal {
    pub new_owner: Address,
    pub new_meta_address: Bytes,
    pub proposed_at: u32,
    pub approvals: Vec<Address>,
}

/// Errors.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum NamesError {
    NameTaken = 1,
    NameTooShort = 2,
    NameTooLong = 3,
    InvalidNameCharacter = 4,
    InvalidMetaAddress = 5,
    NameNotFound = 6,
    NotOwner = 7,
    SignatureExpired = 8,
    SignatureReplay = 9,
    InvalidSigner = 10,
    NotGuardian = 11,
    NoProposal = 12,
    ProposalAlreadyExists = 13,
    AlreadyApproved = 14,
    DelayNotElapsed = 15,
    ThresholdNotMet = 16,
    TooManyGuardians = 17,
    InvalidThreshold = 18,
    InvalidExtendLedger = 19,
    ParentNotFound = 20,
    NameTooDeep = 21,
}

const TTL_THRESHOLD: u32 = 17280;    // ~1 day
const TTL_EXTEND_TO: u32 = 518400;   // ~30 days

#[contract]
pub struct WraithNamesContract;

#[contractimpl]
impl WraithNamesContract {
    /// Register a name mapped to a stealth meta-address.
    pub fn register(
        env: Env,
        owner: Address,
        name: String,
        stealth_meta_address: Bytes,
    ) -> Result<(), NamesError> {
        owner.require_auth();
        Self::register_internal(&env, owner, name, stealth_meta_address)
    }

    /// Register a name on behalf of an owner using a signed authorization.
    pub fn register_on_behalf(
        env: Env,
        owner: Address,
        name: String,
        stealth_meta_address: Bytes,
        verifying_key: BytesN<32>,
        signature: BytesN<64>,
        expiry: u64,
    ) -> Result<(), NamesError> {
        let replay_key = Self::verify_on_behalf_authorization(
            &env,
            &owner,
            &verifying_key,
            b"wraith-names:register",
            &name,
            &stealth_meta_address,
            &signature,
            expiry,
        )?;
        Self::register_internal(&env, owner, name, stealth_meta_address)?;
        env.storage().persistent().set(&DataKey::Replay(replay_key), &true);
        Ok(())
    }

    /// Update the meta-address for an existing name.
    pub fn update(
        env: Env,
        owner: Address,
        name: String,
        new_meta_address: Bytes,
    ) -> Result<(), NamesError> {
        owner.require_auth();
        Self::update_internal(&env, owner, name, new_meta_address)
    }

    /// Update a name on behalf of an owner using a signed authorization.
    pub fn update_on_behalf(
        env: Env,
        owner: Address,
        name: String,
        new_meta_address: Bytes,
        verifying_key: BytesN<32>,
        signature: BytesN<64>,
        expiry: u64,
    ) -> Result<(), NamesError> {
        let replay_key = Self::verify_on_behalf_authorization(
            &env,
            &owner,
            &verifying_key,
            b"wraith-names:update",
            &name,
            &new_meta_address,
            &signature,
            expiry,
        )?;
        Self::update_internal(&env, owner, name, new_meta_address)?;
        env.storage().persistent().set(&DataKey::Replay(replay_key), &true);
        Ok(())
    }

    /// Release a name, making it available again.
    pub fn release(env: Env, owner: Address, name: String) -> Result<(), NamesError> {
        owner.require_auth();
        Self::release_internal(&env, owner, name)
    }

    /// Release a name on behalf of an owner using a signed authorization.
    pub fn release_on_behalf(
        env: Env,
        owner: Address,
        name: String,
        verifying_key: BytesN<32>,
        signature: BytesN<64>,
        expiry: u64,
    ) -> Result<(), NamesError> {
        let empty_meta = Bytes::new(&env);
        let replay_key = Self::verify_on_behalf_authorization(
            &env,
            &owner,
            &verifying_key,
            b"wraith-names:release",
            &name,
            &empty_meta,
            &signature,
            expiry,
        )?;
        Self::release_internal(&env, owner, name)?;
        env.storage().persistent().set(&DataKey::Replay(replay_key), &true);
        Ok(())
    }

    fn verify_on_behalf_authorization(
        env: &Env,
        owner: &Address,
        verifying_key: &BytesN<32>,
        operation: &[u8],
        name: &String,
        stealth_meta_address: &Bytes,
        signature: &BytesN<64>,
        expiry: u64,
    ) -> Result<BytesN<32>, NamesError> {
        let current_sequence = u64::from(env.ledger().sequence());
        if current_sequence >= expiry {
            return Err(NamesError::SignatureExpired);
        }

        // Verify the verifying_key matches the owner address
        Self::verify_owner_key(env, owner, verifying_key)?;

        let message = Self::authorization_message(
            env,
            operation,
            name,
            stealth_meta_address,
            expiry,
        );
        let message_hash = env.crypto().sha256(&message);

        let replay_key: BytesN<32> = BytesN::from_array(env, &message_hash.to_array());

        if env.storage().persistent().has(&DataKey::Replay(replay_key.clone())) {
            return Err(NamesError::SignatureReplay);
        }

        let digest = Bytes::from(message_hash.clone());
        env.crypto().ed25519_verify(verifying_key, &digest, signature);

        Ok(replay_key)
    }

    /// Verify that a public key corresponds to the given owner address.
    /// Uses strkey encoding: ed25519 accounts encode as 'G' + base32(version||key||crc16).
    fn verify_owner_key(_env: &Env, owner: &Address, verifying_key: &BytesN<32>) -> Result<(), NamesError> {
        let expected = Self::ed25519_to_strkey_bytes(verifying_key);
        let actual = owner.to_string();
        let actual_len = actual.len() as usize;
        if actual_len != 56 {
            return Err(NamesError::InvalidSigner);
        }
        let mut actual_buf = [0u8; 56];
        actual.copy_into_slice(&mut actual_buf);
        if actual_buf != expected {
            return Err(NamesError::InvalidSigner);
        }
        Ok(())
    }

    /// Compute the StrKey 'G...' byte representation for an ed25519 public key.
    fn ed25519_to_strkey_bytes(key: &BytesN<32>) -> [u8; 56] {
        const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let key_arr = key.to_array();

        // Build payload: version(1) + key(32) + crc(2) = 35 bytes
        let mut payload = [0u8; 35];
        payload[0] = 6 << 3; // ed25519 account version byte (encodes to 'G')
        payload[1..33].copy_from_slice(&key_arr);

        // CRC16-XMODEM (poly 0x1021, init 0x0000)
        let mut crc: u16 = 0;
        for &b in &payload[..33] {
            crc ^= (b as u16) << 8;
            for _ in 0..8 {
                if crc & 0x8000 != 0 {
                    crc = (crc << 1) ^ 0x1021;
                } else {
                    crc <<= 1;
                }
            }
        }
        payload[33] = (crc & 0xFF) as u8;
        payload[34] = (crc >> 8) as u8;

        // Base32 encode 35 bytes → 56 chars
        let mut out = [0u8; 56];
        let mut buf: u32 = 0;
        let mut bits: i32 = 0;
        let mut pos = 0;
        for &b in &payload {
            buf = (buf << 8) | (b as u32);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out[pos] = BASE32[((buf >> bits) & 0x1F) as usize];
                pos += 1;
            }
        }
        out
    }

    fn register_internal(
        env: &Env,
        owner: Address,
        name: String,
        stealth_meta_address: Bytes,
    ) -> Result<(), NamesError> {
        Self::validate_name(env, &name)?;
        if stealth_meta_address.len() != 64 {
            return Err(NamesError::InvalidMetaAddress);
        }

        let name_hash = Self::hash_name(env, &name);
        let name_key = DataKey::Name(name_hash.clone());

        if env.storage().persistent().has(&name_key) {
            return Err(NamesError::NameTaken);
        }

        let parent_hash = Self::parse_parent_hash(env, &name)?;
        if let Some(ref ph) = parent_hash {
            let parent: NameEntry = env
                .storage()
                .persistent()
                .get(&DataKey::Name(ph.clone()))
                .ok_or(NamesError::ParentNotFound)?;
            if parent.owner != owner {
                return Err(NamesError::NotOwner);
            }
        }

        let entry = NameEntry {
            name: name.clone(),
            stealth_meta_address: stealth_meta_address.clone(),
            owner,
            parent: parent_hash,
        };

        env.storage().persistent().set(&name_key, &entry);

        let meta_hash = BytesN::from_array(env, &env.crypto().sha256(&stealth_meta_address).to_array());
        let reverse_key = DataKey::Reverse(meta_hash);
        env.storage().persistent().set(&reverse_key, &name_hash);

        Self::extend_ttls(&env, &name_key, Some(&reverse_key));

        env.events().publish(
            (symbol_short!("register"), name_hash),
            (name, stealth_meta_address),
        );

        Ok(())
    }

    fn update_internal(
        env: &Env,
        owner: Address,
        name: String,
        new_meta_address: Bytes,
    ) -> Result<(), NamesError> {
        if new_meta_address.len() != 64 {
            return Err(NamesError::InvalidMetaAddress);
        }

        let name_hash = Self::hash_name(env, &name);
        let name_key = DataKey::Name(name_hash.clone());

        let entry: NameEntry = env
            .storage()
            .persistent()
            .get(&name_key)
            .ok_or(NamesError::NameNotFound)?;

        Self::require_manager(&env, &owner, &entry)?;

        let old_meta_hash = BytesN::from_array(
            env,
            &env.crypto().sha256(&entry.stealth_meta_address).to_array(),
        );
        env.storage()
            .persistent()
            .remove(&DataKey::Reverse(old_meta_hash));

        let new_entry = NameEntry {
            name: name.clone(),
            stealth_meta_address: new_meta_address.clone(),
            owner,
            parent: entry.parent,
        };
        env.storage().persistent().set(&name_key, &new_entry);

        let new_meta_hash = BytesN::from_array(env, &env.crypto().sha256(&new_meta_address).to_array());
        let reverse_key = DataKey::Reverse(new_meta_hash);
        env.storage()
            .persistent()
            .set(&reverse_key, &name_hash);

        Self::extend_ttls(&env, &name_key, Some(&reverse_key));

        env.events().publish(
            (symbol_short!("update"), name_hash),
            (name, new_meta_address),
        );

        Ok(())
    }

    fn release_internal(env: &Env, owner: Address, name: String) -> Result<(), NamesError> {
        let name_hash = Self::hash_name(env, &name);
        let name_key = DataKey::Name(name_hash.clone());

        let entry: NameEntry = env
            .storage()
            .persistent()
            .get(&name_key)
            .ok_or(NamesError::NameNotFound)?;

        Self::require_manager(&env, &owner, &entry)?;

        let meta_hash = BytesN::from_array(env, &env.crypto().sha256(&entry.stealth_meta_address).to_array());
        env.storage()
            .persistent()
            .remove(&DataKey::Reverse(meta_hash));

        env.storage().persistent().remove(&name_key);

        env.events()
            .publish((symbol_short!("release"), name_hash), name);

        Ok(())
    }

    /// Check if caller is the name owner or (for subdomains) the parent owner.
    fn require_manager(env: &Env, caller: &Address, entry: &NameEntry) -> Result<(), NamesError> {
        if caller == &entry.owner {
            return Ok(());
        }
        if let Some(ref parent_hash) = entry.parent {
            let parent: NameEntry = env
                .storage()
                .persistent()
                .get(&DataKey::Name(parent_hash.clone()))
                .ok_or(NamesError::ParentNotFound)?;
            if caller == &parent.owner {
                return Ok(());
            }
        }
        Err(NamesError::NotOwner)
    }

    /// Parse the parent label hash from a dotted name.
    fn parse_parent_hash(env: &Env, name: &String) -> Result<Option<BytesN<32>>, NamesError> {
        let len = name.len() as usize;
        let mut buf = [0u8; MAX_NAME_LEN];
        name.copy_into_slice(&mut buf[..len]);

        let mut last_dot: Option<usize> = None;
        for i in (0..len).rev() {
            if buf[i] == b'.' {
                last_dot = Some(i);
                break;
            }
        }

        if let Some(dot_pos) = last_dot {
            for i in 0..dot_pos {
                if buf[i] == b'.' {
                    return Err(NamesError::NameTooDeep);
                }
            }
            let parent_label = &buf[dot_pos + 1..len];
            let parent_bytes = Bytes::from_slice(env, parent_label);
            let hash = env.crypto().sha256(&parent_bytes);
            Ok(Some(BytesN::from_array(env, &hash.to_array())))
        } else {
            Ok(None)
        }
    }

    /// Resolve a name to its stealth meta-address.
    pub fn resolve(env: Env, name: String) -> Result<Bytes, NamesError> {
        let name_hash = Self::hash_name(&env, &name);
        let name_key = DataKey::Name(name_hash);
        let entry: NameEntry = env
            .storage()
            .persistent()
            .get(&name_key)
            .ok_or(NamesError::NameNotFound)?;

        // For subdomains, verify parent still exists
        if let Some(ref parent_hash) = entry.parent {
            if !env.storage().persistent().has(&DataKey::Name(parent_hash.clone())) {
                return Err(NamesError::NameNotFound);
            }
        }

        Self::extend_ttls(&env, &name_key, None);

        Ok(entry.stealth_meta_address)
    }

    /// Reverse lookup: find the name for a given stealth meta-address.
    pub fn name_of(env: Env, stealth_meta_address: Bytes) -> Result<String, NamesError> {
        let meta_hash =
            BytesN::from_array(&env, &env.crypto().sha256(&stealth_meta_address).to_array());
        let reverse_key = DataKey::Reverse(meta_hash);
        let name_hash: BytesN<32> = env
            .storage()
            .persistent()
            .get(&reverse_key)
            .ok_or(NamesError::NameNotFound)?;
        let name_key = DataKey::Name(name_hash);
        let entry: NameEntry = env
            .storage()
            .persistent()
            .get(&name_key)
            .ok_or(NamesError::NameNotFound)?;

        Self::extend_ttls(&env, &name_key, Some(&reverse_key));

        Ok(entry.name)
    }

    /// Extend the TTL of a registered name to a future ledger.
    pub fn extend_name_ttl(
        env: Env,
        name: String,
        extend_to_ledger: u32,
    ) -> Result<(), NamesError> {
        let current_ledger = env.ledger().sequence();
        if extend_to_ledger <= current_ledger {
            return Err(NamesError::InvalidExtendLedger);
        }

        let name_hash = Self::hash_name(&env, &name);
        let name_key = DataKey::Name(name_hash.clone());

        let entry: NameEntry = env
            .storage()
            .persistent()
            .get(&name_key)
            .ok_or(NamesError::NameNotFound)?;

        let meta_hash = BytesN::from_array(&env, &env.crypto().sha256(&entry.stealth_meta_address).to_array());
        let reverse_key = DataKey::Reverse(meta_hash);

        env.storage().persistent().extend_ttl(&name_key, current_ledger, extend_to_ledger);
        env.storage().persistent().extend_ttl(&reverse_key, current_ledger, extend_to_ledger);
        env.storage().instance().extend_ttl(current_ledger, extend_to_ledger);

        env.events().publish(
            (symbol_short!("extend"), name_hash),
            extend_to_ledger,
        );

        Ok(())
    }

    fn extend_ttls(env: &Env, name_key: &DataKey, reverse_key: Option<&DataKey>) {
        env.storage().persistent().extend_ttl(name_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        if let Some(r_key) = reverse_key {
            env.storage().persistent().extend_ttl(r_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
    }

    /// Hash a name string to BytesN<32> for use as storage key.
    fn hash_name(env: &Env, name: &String) -> BytesN<32> {
        let len = name.len() as usize;
        let mut buf = [0u8; MAX_NAME_LEN];
        name.copy_into_slice(&mut buf[..len]);
        let name_bytes = Bytes::from_slice(env, &buf[..len]);
        BytesN::from_array(env, &env.crypto().sha256(&name_bytes).to_array())
    }

    fn authorization_message(
        env: &Env,
        operation: &[u8],
        name: &String,
        stealth_meta_address: &Bytes,
        expiry: u64,
    ) -> Bytes {
        let mut message = Bytes::from_slice(env, WRAITH_NAMES_DOMAIN);
        message.extend_from_slice(operation);
        let name_len = name.len() as usize;
        let mut name_buf = [0u8; MAX_NAME_LEN];
        name.copy_into_slice(&mut name_buf[..name_len]);
        let name_bytes = Bytes::from_slice(env, &name_buf[..name_len]);
        message.append(&name_bytes);
        message.append(stealth_meta_address);
        message.extend_from_slice(&expiry.to_be_bytes());
        message
    }

    /// Validate name: 3-32 chars, lowercase alphanumeric and dots (for subdomains).
    fn validate_name(_env: &Env, name: &String) -> Result<(), NamesError> {
        let len = name.len() as usize;
        if len < MIN_LABEL_LEN {
            return Err(NamesError::NameTooShort);
        }
        if len > MAX_NAME_LEN {
            return Err(NamesError::NameTooLong);
        }

        let mut buf = [0u8; MAX_NAME_LEN];
        name.copy_into_slice(&mut buf[..len]);

        for i in 0..len {
            let c = buf[i];
            if !(c >= b'a' && c <= b'z') && !(c >= b'0' && c <= b'9') && c != b'.' {
                return Err(NamesError::InvalidNameCharacter);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use ed25519_dalek::SigningKey;
    use proptest::prelude::*;
    use soroban_sdk::TryFromVal;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::xdr::{AccountId, PublicKey, ScAddress, Uint256};
    use soroban_sdk::{Bytes, Env, String};

    fn signing_account(env: &Env, seed: [u8; 32]) -> (Address, SigningKey, BytesN<32>) {
        let signing_key = SigningKey::from_bytes(&seed);
        let vk_bytes = signing_key.verifying_key().to_bytes();
        let public_key = Uint256::try_from(vk_bytes.as_ref())
            .expect("valid ed25519 key");
        let sc_address = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(public_key)));
        let owner = Address::try_from_val(env, &sc_address).expect("account address");
        let verifying_key = BytesN::from_array(env, &vk_bytes);
        (owner, signing_key, verifying_key)
    }

    fn sign_authorization(
        env: &Env,
        signing_key: &SigningKey,
        operation: &[u8],
        name: &String,
        stealth_meta_address: &Bytes,
        expiry: u64,
    ) -> BytesN<64> {
        use ed25519_dalek::Signer;

        let message = WraithNamesContract::authorization_message(
            env,
            operation,
            name,
            stealth_meta_address,
            expiry,
        );
        let message_hash = env.crypto().sha256(&message);
        let message_bytes = message_hash.to_array();
        let signature = signing_key.sign(&message_bytes);
        BytesN::from_array(env, &signature.to_bytes())
    }

    #[test]
    fn test_register_and_resolve() {
        use soroban_sdk::testutils::{Address as _, Ledger};

        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let name = String::from_str(&env, "alice");
        let meta = Bytes::from_slice(&env, &[1u8; 64]);

        client.register(&owner, &name, &meta);
        assert_eq!(client.resolve(&name), meta);
    }

    #[test]
    fn test_register_on_behalf() {
        let env = Env::default();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let (owner, signing_key, verifying_key) = signing_account(&env, [7u8; 32]);
        let name = String::from_str(&env, "eve");
        let meta = Bytes::from_slice(&env, &[42u8; 64]);
        let expiry = u64::from(env.ledger().sequence()) + 10;
        let signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:register",
            &name,
            &meta,
            expiry,
        );

        client.register_on_behalf(&owner, &name, &meta, &verifying_key, &signature, &expiry);

        let resolved = client.resolve(&name);
        assert_eq!(resolved, meta);
    }

    #[test]
    #[should_panic]
    fn test_register_on_behalf_wrong_signer_panics() {
        let env = Env::default();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let (owner, _, _) = signing_account(&env, [11u8; 32]);
        let (_, wrong_signing_key, wrong_vk) = signing_account(&env, [22u8; 32]);
        let name = String::from_str(&env, "mallory");
        let meta = Bytes::from_slice(&env, &[5u8; 64]);
        let expiry = u64::from(env.ledger().sequence()) + 10;
        let signature = sign_authorization(
            &env,
            &wrong_signing_key,
            b"wraith-names:register",
            &name,
            &meta,
            expiry,
        );

        // Wrong verifying_key for this owner — should fail verification
        client.register_on_behalf(&owner, &name, &meta, &wrong_vk, &signature, &expiry);
    }

    #[test]
    fn test_register_on_behalf_expired() {
        let env = Env::default();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let (owner, signing_key, verifying_key) = signing_account(&env, [33u8; 32]);
        let name = String::from_str(&env, "trent");
        let meta = Bytes::from_slice(&env, &[8u8; 64]);
        let expiry = u64::from(env.ledger().sequence());
        let signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:register",
            &name,
            &meta,
            expiry,
        );

        let result = client.try_register_on_behalf(&owner, &name, &meta, &verifying_key, &signature, &expiry);
        assert_eq!(result, Err(Ok(NamesError::SignatureExpired)));
    }

    #[test]
    fn test_register_on_behalf_replay() {
        let env = Env::default();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let (owner, signing_key, verifying_key) = signing_account(&env, [44u8; 32]);
        let name = String::from_str(&env, "victor");
        let meta = Bytes::from_slice(&env, &[9u8; 64]);
        let expiry = u64::from(env.ledger().sequence()) + 10;
        let signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:register",
            &name,
            &meta,
            expiry,
        );

        client.register_on_behalf(&owner, &name, &meta, &verifying_key, &signature, &expiry);
        let result = client.try_register_on_behalf(&owner, &name, &meta, &verifying_key, &signature, &expiry);
        assert_eq!(result, Err(Ok(NamesError::SignatureReplay)));
    }

    #[test]
    fn test_update_on_behalf_and_release_on_behalf() {
        let env = Env::default();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let (owner, signing_key, verifying_key) = signing_account(&env, [55u8; 32]);
        let name = String::from_str(&env, "wendy");
        let meta = Bytes::from_slice(&env, &[10u8; 64]);
        let expiry = u64::from(env.ledger().sequence()) + 10;
        let register_signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:register",
            &name,
            &meta,
            expiry,
        );

        client.register_on_behalf(&owner, &name, &meta, &verifying_key, &register_signature, &expiry);

        let updated_meta = Bytes::from_slice(&env, &[11u8; 64]);
        let update_expiry = u64::from(env.ledger().sequence()) + 10;
        let update_signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:update",
            &name,
            &updated_meta,
            update_expiry,
        );
        client.update_on_behalf(&owner, &name, &updated_meta, &verifying_key, &update_signature, &update_expiry);
        assert_eq!(client.resolve(&name), updated_meta);

        let release_expiry = u64::from(env.ledger().sequence()) + 10;
        let release_signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:release",
            &name,
            &Bytes::new(&env),
            release_expiry,
        );
        client.release_on_behalf(&owner, &name, &verifying_key, &release_signature, &release_expiry);

        let result = client.try_resolve(&name);
        assert_eq!(result, Err(Ok(NamesError::NameNotFound)));
    }

    #[test]
    fn test_on_behalf_malformed_inputs() {
        let env = Env::default();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let (owner, signing_key, verifying_key) = signing_account(&env, [66u8; 32]);
        let name = String::from_str(&env, "zoe");
        let invalid_meta = Bytes::from_slice(&env, &[1u8; 63]);
        let expiry = u64::from(env.ledger().sequence()) + 10;
        let signature = sign_authorization(
            &env,
            &signing_key,
            b"wraith-names:register",
            &name,
            &invalid_meta,
            expiry,
        );

        let result = client.try_register_on_behalf(&owner, &name, &invalid_meta, &verifying_key, &signature, &expiry);
        assert_eq!(result, Err(Ok(NamesError::InvalidMetaAddress)));
    }

    proptest! {
        #[test]
        fn prop_register_on_behalf_roundtrip(
            seed in any::<[u8; 32]>(),
            meta_seed in any::<[u8; 64]>(),
            name in proptest::string::string_regex("[a-z0-9]{3,32}").expect("valid name strategy"),
        ) {
            let env = Env::default();

            let contract_id = env.register(WraithNamesContract, ());
            let client = WraithNamesContractClient::new(&env, &contract_id);

            let (owner, signing_key, verifying_key) = signing_account(&env, seed);
            let name = String::from_str(&env, &name);
            let meta = Bytes::from_slice(&env, &meta_seed);
            let expiry = u64::from(env.ledger().sequence()) + 10;
            let signature = sign_authorization(
                &env,
                &signing_key,
                b"wraith-names:register",
                &name,
                &meta,
                expiry,
            );

            client.register_on_behalf(&owner, &name, &meta, &verifying_key, &signature, &expiry);
            prop_assert_eq!(client.resolve(&name), meta);
        }
    }

    #[test]
    fn test_subdomain_register_and_resolve() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let parent = String::from_str(&env, "alice");
        let parent_meta = Bytes::from_slice(&env, &[42u8; 64]);
        client.register(&owner, &parent, &parent_meta);

        let sub = String::from_str(&env, "pay.alice");
        let sub_meta = Bytes::from_slice(&env, &[7u8; 64]);
        client.register(&owner, &sub, &sub_meta);

        assert_eq!(client.resolve(&sub), sub_meta);
        assert_eq!(client.resolve(&parent), parent_meta);
    }

    #[test]
    fn test_subdomain_requires_existing_parent() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let sub = String::from_str(&env, "team.ghost");
        let meta = Bytes::from_slice(&env, &[3u8; 64]);

        let result = client.try_register(&owner, &sub, &meta);
        assert_eq!(result, Err(Ok(NamesError::ParentNotFound)));
    }

    #[test]
    fn test_subdomain_permission_boundary() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let attacker = Address::generate(&env);
        let parent = String::from_str(&env, "alice");
        let parent_meta = Bytes::from_slice(&env, &[42u8; 64]);
        client.register(&owner, &parent, &parent_meta);

        let sub = String::from_str(&env, "pay.alice");
        let sub_meta = Bytes::from_slice(&env, &[7u8; 64]);
        let result = client.try_register(&attacker, &sub, &sub_meta);
        assert_eq!(result, Err(Ok(NamesError::NotOwner)));

        client.register(&owner, &sub, &sub_meta);
        let other_meta = Bytes::from_slice(&env, &[8u8; 64]);
        assert_eq!(client.try_update(&attacker, &sub, &other_meta), Err(Ok(NamesError::NotOwner)));
        assert_eq!(client.try_release(&attacker, &sub), Err(Ok(NamesError::NotOwner)));
    }

    #[test]
    fn test_subdomain_update_and_release_by_parent_owner() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let parent = String::from_str(&env, "alice");
        let parent_meta = Bytes::from_slice(&env, &[42u8; 64]);
        client.register(&owner, &parent, &parent_meta);

        let sub = String::from_str(&env, "pay.alice");
        let sub_meta = Bytes::from_slice(&env, &[7u8; 64]);
        client.register(&owner, &sub, &sub_meta);

        let new_meta = Bytes::from_slice(&env, &[9u8; 64]);
        client.update(&owner, &sub, &new_meta);
        assert_eq!(client.resolve(&sub), new_meta);

        client.release(&owner, &sub);
        assert_eq!(client.try_resolve(&sub), Err(Ok(NamesError::NameNotFound)));
        client.register(&owner, &sub, &sub_meta);
        assert_eq!(client.resolve(&sub), sub_meta);
    }

    #[test]
    fn test_subdomain_orphaned_when_parent_released() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let parent = String::from_str(&env, "alice");
        let parent_meta = Bytes::from_slice(&env, &[42u8; 64]);
        client.register(&owner, &parent, &parent_meta);

        let sub = String::from_str(&env, "pay.alice");
        let sub_meta = Bytes::from_slice(&env, &[7u8; 64]);
        client.register(&owner, &sub, &sub_meta);

        client.release(&owner, &parent);
        assert_eq!(client.try_resolve(&sub), Err(Ok(NamesError::NameNotFound)));
    }

    #[test]
    fn test_name_too_deep() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(WraithNamesContract, ());
        let client = WraithNamesContractClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let meta = Bytes::from_slice(&env, &[1u8; 64]);

        let result = client.try_register(&owner, &String::from_str(&env, "a.b.alice"), &meta);
        assert_eq!(result, Err(Ok(NamesError::NameTooDeep)));
    }
}
 