// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// =============================================================================
// Jumbo Pay L2 — flattened single-file build
// =============================================================================
// Every Jumbo Pay contract in one file: ValidatorRegistry, AssetRegistry,
// Wallet, MultiSigWallet, WalletFactory, PaymentGateway, Bridge, and
// HandleRegistryEscrow (the contract that lets the uploaded Infinity Stack
// backend run against this chain with zero backend code changes — see its
// exact ABI match in HandleRegistryEscrow's header comment).
//
// Status: manually reviewed, never compiled (no solc/cargo/forge or network
// access existed in the environment this was written in). Run a real
// `solc`/Hardhat/Foundry compile before trusting this further.
//
// This chain needs NO custom precompile — every contract here (including
// Bridge, after removing its incidental BLAKE3-hash dependency) runs on
// stock, unmodified go-ethereum.
//
// NON-CUSTODIAL WALLETS TIED TO SIGN-IN METHOD — how this actually works:
// WalletFactory.issueIndividualWalletWithSignInMethod records WHICH method
// (Phone/Google/Email/ExternalWallet) authenticated the user a wallet was
// issued for, as pure audit metadata. It does NOT derive, hold, or see any
// key material, and it must not: deriving a private key directly from a
// phone number or Google ID would be a severe vulnerability (both are
// low-entropy, guessable identifiers, not real cryptographic secrets). The
// actual non-custodial guarantee comes from an MPC-TSS embedded-wallet
// provider (e.g. Particle Network, already integrated in the uploaded
// Infinity Stack web app) generating a real key through secure multi-party
// computation AFTER phone/Google authentication — this contract just
// issues the on-chain wallet for whatever address that provider hands
// back, and records which method was used for your own records.
//
// Deploy order: ValidatorRegistry -> AssetRegistry -> Wallet (implementation)
// -> MultiSigWallet (implementation) -> WalletFactory(admin, walletImpl,
// multiSigImpl) [auto-registers individual / business-standard / bank-tier1
// / cooperative-standard / merchant-pos templates immediately] ->
// PaymentGateway -> Bridge -> HandleRegistryEscrow(admin, relayer). See
// l2-jumbopay/deploy/scripts/deploy.js for a working Hardhat implementation.
//
// Creating a Cooperative account once this is deployed:
//   walletFactory.issueInstitutionalWallet(
//     keccak256("cooperative-standard"), [signer1, signer2, signer3],
//     2 /* threshold */, dailyLimitWei, salt
//   )
//
// Issuing an Individual wallet for a Particle-Network-authenticated user
// (phone or Google sign-in), tagging which method was used:
//   walletFactory.issueIndividualWalletWithSignInMethod(
//     keccak256("individual"), particleGeneratedAddress,
//     1 /* SignInMethod.Phone, or 2 for Google */, salt
//   )
// =============================================================================


// =============================================================================
// Validator lifecycle registry (deployed independently on Jumbo Pay too)  (source: contracts/ValidatorRegistry.sol)
// =============================================================================

/// @title ValidatorRegistry
/// @notice Tracks the lifecycle of Kifaru validators: registration,
///         staking, suspension (temporary, recoverable), and permanent bans
///         (terminal — a banned validator can never re-register with the
///         same address). Consumed by PoWConsensus for block acceptance and
///         by Oracle/KifaruNativeLib for eligibility and transfer checks.
contract ValidatorRegistry {
    enum Status {
        Unregistered,
        Active,
        Suspended,
        Banned
    }

    struct Validator {
        Status status;
        uint256 stake;
        uint256 registeredAt;
        uint256 suspendedUntil; // 0 if not suspended
        uint256 strikeCount;
        string reason; // most recent suspension/ban reason, for transparency
    }

    address public admin;
    uint256 public minStake;
    uint256 public suspensionDuration; // default suspension length in seconds
    uint256 public strikesBeforeBan; // strikes accumulated before an automatic permanent ban

    mapping(address => Validator) public validators;
    address[] public validatorList;

    event ValidatorRegistered(address indexed validator, uint256 stake);
    event ValidatorSuspended(address indexed validator, uint256 until, string reason);
    event ValidatorReinstated(address indexed validator);
    event ValidatorBanned(address indexed validator, string reason);
    event StakeIncreased(address indexed validator, uint256 newTotal);
    event StakeWithdrawn(address indexed validator, uint256 amount);

    error NotAdmin();
    error AlreadyRegistered(address validator);
    error PermanentlyBanned(address validator);
    error InsufficientStake(uint256 provided, uint256 required);
    error NotRegistered(address validator);
    error StillSuspended(address validator, uint256 until);
    error WithdrawalExceedsStake(uint256 requested, uint256 available);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor(address _admin, uint256 _minStake, uint256 _suspensionDuration, uint256 _strikesBeforeBan) {
        admin = _admin;
        minStake = _minStake;
        suspensionDuration = _suspensionDuration;
        strikesBeforeBan = _strikesBeforeBan;
    }

    // ────────────────────────────── Registration ──────────────────────────────

    function register() external payable {
        Validator storage v = validators[msg.sender];
        if (v.status == Status.Banned) revert PermanentlyBanned(msg.sender);
        if (v.status != Status.Unregistered) revert AlreadyRegistered(msg.sender);
        if (msg.value < minStake) revert InsufficientStake(msg.value, minStake);

        v.status = Status.Active;
        v.stake = msg.value;
        v.registeredAt = block.timestamp;

        validatorList.push(msg.sender);
        emit ValidatorRegistered(msg.sender, msg.value);
    }

    function addStake() external payable {
        Validator storage v = validators[msg.sender];
        if (v.status == Status.Unregistered) revert NotRegistered(msg.sender);
        if (v.status == Status.Banned) revert PermanentlyBanned(msg.sender);

        v.stake += msg.value;
        emit StakeIncreased(msg.sender, v.stake);
    }

    function withdrawStake(uint256 amount) external {
        Validator storage v = validators[msg.sender];
        if (v.status == Status.Unregistered) revert NotRegistered(msg.sender);
        if (amount > v.stake) revert WithdrawalExceedsStake(amount, v.stake);

        v.stake -= amount;
        if (v.stake < minStake && v.status == Status.Active) {
            _suspend(msg.sender, "stake fell below minimum");
        }

        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "ValidatorRegistry: withdrawal transfer failed");
        emit StakeWithdrawn(msg.sender, amount);
    }

    // ────────────────────────────── Admin actions ──────────────────────────────

    /// @notice Temporary suspension — recoverable after `suspensionDuration`
    ///         or via explicit admin reinstatement. Accumulates a strike;
    ///         hitting `strikesBeforeBan` escalates automatically to a
    ///         permanent ban.
    function suspend(address validator, string calldata reason) external onlyAdmin {
        _requireRegisteredNotBanned(validator);
        _suspend(validator, reason);
    }

    function _suspend(address validator, string memory reason) private {
        Validator storage v = validators[validator];
        v.status = Status.Suspended;
        v.suspendedUntil = block.timestamp + suspensionDuration;
        v.reason = reason;
        v.strikeCount += 1;

        emit ValidatorSuspended(validator, v.suspendedUntil, reason);

        if (v.strikeCount >= strikesBeforeBan) {
            _ban(validator, "automatic ban: strike threshold exceeded");
        }
    }

    /// @notice Reinstates a suspended validator early, at admin discretion.
    function reinstate(address validator) external onlyAdmin {
        Validator storage v = validators[validator];
        if (v.status != Status.Suspended) revert NotRegistered(validator);
        v.status = Status.Active;
        v.suspendedUntil = 0;
        emit ValidatorReinstated(validator);
    }

    /// @notice Self-service reinstatement once the suspension window has
    ///         naturally elapsed — no admin action required.
    function reinstateSelf() external {
        Validator storage v = validators[msg.sender];
        if (v.status != Status.Suspended) revert NotRegistered(msg.sender);
        if (block.timestamp < v.suspendedUntil) revert StillSuspended(msg.sender, v.suspendedUntil);
        v.status = Status.Active;
        v.suspendedUntil = 0;
        emit ValidatorReinstated(msg.sender);
    }

    /// @notice Permanent, terminal ban. The validator's address can never
    ///         re-register. Stake remains withdrawable (slashing, if desired,
    ///         is a separate explicit admin action, not implicit in a ban).
    function ban(address validator, string calldata reason) external onlyAdmin {
        _requireRegisteredNotBanned(validator);
        _ban(validator, reason);
    }

    function _ban(address validator, string memory reason) private {
        Validator storage v = validators[validator];
        v.status = Status.Banned;
        v.reason = reason;
        emit ValidatorBanned(validator, reason);
    }

    function _requireRegisteredNotBanned(address validator) private view {
        Validator storage v = validators[validator];
        if (v.status == Status.Unregistered) revert NotRegistered(validator);
        if (v.status == Status.Banned) revert PermanentlyBanned(validator);
    }

    // ───────────────────────────────── Views ─────────────────────────────────

    function isActiveValidator(address account) external view returns (bool) {
        return validators[account].status == Status.Active;
    }

    function isBanned(address account) external view returns (bool) {
        return validators[account].status == Status.Banned;
    }

    function validatorCount() external view returns (uint256) {
        return validatorList.length;
    }
}


// =============================================================================
// Foreign-asset-ID <-> local-token mapping  (source: contracts/AssetRegistry.sol)
// =============================================================================

/// @title AssetRegistry
/// @notice Maps foreign-chain asset identifiers (a Substrate asset ID, or
///         another EVM chain's token address, opaquely encoded as bytes32)
///         to the corresponding local KRC20 contract address, and back.
///         This is what `Bridge.release()` needs resolved BEFORE it's
///         called — Bridge.sol itself takes an already-resolved `token`
///         address, it doesn't do foreign-ID resolution. The relayer
///         (`rust/relayer/src/evm.rs`) queries this registry to fill in
///         that address instead of using a placeholder.
/// @dev Mappings are scoped per source chain ID, since a numeric asset ID
///      like "1" means something different on every chain that uses one —
///      there's no such thing as a chain-agnostic asset ID, only
///      (chainId, foreignAssetId) pairs that this contract's admin has
///      explicitly vouched for.
contract AssetRegistry {
    struct Mapping {
        address localToken;
        bool active;
    }

    address public admin;

    /// @dev sourceChainId => foreignAssetId => Mapping
    mapping(uint256 => mapping(bytes32 => Mapping)) private _foreignToLocal;
    /// @dev localToken => destinationChainId => foreignAssetId (reverse lookup,
    ///      used for the EVM->Substrate direction: given a KRC20 address and
    ///      the destination chain, what foreign asset ID represents it there)
    mapping(address => mapping(uint256 => bytes32)) private _localToForeign;

    event AssetMappingRegistered(uint256 indexed chainId, bytes32 indexed foreignAssetId, address indexed localToken);
    event AssetMappingDeactivated(uint256 indexed chainId, bytes32 indexed foreignAssetId);

    error NotAdmin();
    error MappingNotFound(uint256 chainId, bytes32 foreignAssetId);
    error MappingInactive(uint256 chainId, bytes32 foreignAssetId);
    error ZeroAddress();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor(address _admin) {
        admin = _admin;
    }

    /// @notice Registers (or updates) the mapping from a foreign asset ID on
    ///         `chainId` to `localToken`. Also records the reverse mapping,
    ///         so a relayer moving value in either direction can resolve
    ///         what it needs with one call regardless of direction.
    function registerMapping(uint256 chainId, bytes32 foreignAssetId, address localToken) external onlyAdmin {
        if (localToken == address(0)) revert ZeroAddress();

        _foreignToLocal[chainId][foreignAssetId] = Mapping({localToken: localToken, active: true});
        _localToForeign[localToken][chainId] = foreignAssetId;

        emit AssetMappingRegistered(chainId, foreignAssetId, localToken);
    }

    /// @notice Deactivates a mapping without deleting its history — a
    ///         relayer instance that already cached the address should
    ///         still be able to explain why a resolution now fails, rather
    ///         than getting a bare "not found" for a mapping that used to
    ///         be valid.
    function deactivateMapping(uint256 chainId, bytes32 foreignAssetId) external onlyAdmin {
        Mapping storage m = _foreignToLocal[chainId][foreignAssetId];
        if (m.localToken == address(0)) revert MappingNotFound(chainId, foreignAssetId);
        m.active = false;
        emit AssetMappingDeactivated(chainId, foreignAssetId);
    }

    /// @notice Resolves a foreign asset ID (e.g. from a Substrate lock
    ///         event) to the local KRC20 address the relayer should call
    ///         `Bridge.release()` with. Reverts if unmapped or deactivated —
    ///         the relayer should treat either as "do not release", not
    ///         silently fall back to a placeholder.
    function resolveLocalToken(uint256 chainId, bytes32 foreignAssetId) external view returns (address) {
        Mapping storage m = _foreignToLocal[chainId][foreignAssetId];
        if (m.localToken == address(0)) revert MappingNotFound(chainId, foreignAssetId);
        if (!m.active) revert MappingInactive(chainId, foreignAssetId);
        return m.localToken;
    }

    /// @notice Reverse direction: given a local KRC20 and a destination
    ///         chain, what foreign asset ID represents it there. Used when
    ///         locking on EVM and telling the destination chain what asset
    ///         it's about to mint/release.
    function resolveForeignAsset(address localToken, uint256 destinationChainId) external view returns (bytes32) {
        bytes32 foreignId = _localToForeign[localToken][destinationChainId];
        if (foreignId == bytes32(0)) revert MappingNotFound(destinationChainId, bytes32(uint256(uint160(localToken))));
        return foreignId;
    }

    /// @notice Non-reverting existence check, useful for a relayer that
    ///         wants to skip/queue an event rather than crash on an
    ///         unmapped asset.
    function isMapped(uint256 chainId, bytes32 foreignAssetId) external view returns (bool) {
        Mapping storage m = _foreignToLocal[chainId][foreignAssetId];
        return m.localToken != address(0) && m.active;
    }

    function setAdmin(address newAdmin) external onlyAdmin {
        admin = newAdmin;
    }
}


// =============================================================================
// Individual wallet tier  (source: contracts/Wallet.sol)
// =============================================================================

/// @title Wallet
/// @notice The "Individual" wallet tier: a single-owner smart account,
///         deployed as a clone by `WalletFactory` under its Individual
///         template. The owner can execute arbitrary calls through it (send
///         native token, call KRC20/30/90 contracts, interact with the AMM/
///         Bridge, etc.), and the wallet correctly implements the NFT/
///         multi-token receiver hooks so it can actually hold KRC30/KRC90
///         assets — without these, transfers of those assets INTO a smart
///         wallet would revert (KRC30/KRC90 both require a receiving
///         contract to answer the correct selector).
/// @dev Business/Bank/Parastatal wallets use `MultiSigWallet` instead — see
///      that contract's header for why a single-owner design isn't offered
///      to institutional account types even as an option. Deployed once per
///      template and never used directly — every real wallet is a clone
///      pointing at this contract's bytecode, per
///      `WalletFactory._cloneBytecode`. Because clones share logic but not
///      storage, `owner` here is always unset in the implementation
///      contract itself; `init` is called once per clone, immediately after
///      CREATE2 deployment, in the same transaction (see
///      `WalletFactory.issueIndividualWallet`), so no one else can race to
///      call `init` first.
contract Wallet {
    address public owner;
    bool private _initialized;
    uint256 public nonce;

    event Initialized(address indexed owner);
    event Executed(address indexed target, uint256 value, bytes data, bytes result);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event Received(address indexed from, uint256 amount);

    error AlreadyInitialized();
    error NotOwner();
    error ArrayLengthMismatch();
    error CallFailed(uint256 index, bytes returnData);
    error ZeroAddressOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @notice One-time initializer, called by `WalletFactory` immediately
    ///         after this clone is deployed. Not a constructor, since
    ///         minimal proxy clones share the implementation's bytecode and
    ///         can't run per-clone constructor logic.
    function init(address _owner) external {
        if (_initialized) revert AlreadyInitialized();
        if (_owner == address(0)) revert ZeroAddressOwner();
        _initialized = true;
        owner = _owner;
        emit Initialized(_owner);
    }

    /// @notice Executes an arbitrary call from this wallet. This is the
    ///         core primitive: sending native token, calling
    ///         `KRC20.transfer`, approving the AMM, calling
    ///         `Bridge.lock`, etc. are all just `execute` calls with the
    ///         right target/value/data from the owner's perspective.
    function execute(address target, uint256 value, bytes calldata data) external onlyOwner returns (bytes memory) {
        nonce++;
        (bool ok, bytes memory result) = target.call{value: value}(data);
        if (!ok) revert CallFailed(0, result);
        emit Executed(target, value, data, result);
        return result;
    }

    /// @notice Batches multiple calls in one transaction — e.g. approve +
    ///         swap, or approve + bridge-lock, atomically.
    function executeBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external onlyOwner returns (bytes[] memory results) {
        if (targets.length != values.length || targets.length != datas.length) revert ArrayLengthMismatch();

        results = new bytes[](targets.length);
        for (uint256 i = 0; i < targets.length; i++) {
            nonce++;
            (bool ok, bytes memory result) = targets[i].call{value: values[i]}(datas[i]);
            if (!ok) revert CallFailed(i, result);
            results[i] = result;
            emit Executed(targets[i], values[i], datas[i], result);
        }
    }

    /// @notice Hands control to a new address — e.g. the moment a
    ///         custodially-issued wallet "graduates" to player self-custody
    ///         (see WalletFactory usage notes). The zero-address check here
    ///         matters more than it looks: unlike a bad `init` call (which
    ///         just means retrying deployment before anything is funded),
    ///         this wallet may already hold real funds — passing the zero
    ///         address would permanently brick it with no recovery path.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddressOwner();
        address previous = owner;
        owner = newOwner;
        emit OwnershipTransferred(previous, newOwner);
    }

    // ─────────────────────────── Receiver hooks ───────────────────────────
    //
    // Without these, KRC30.safeTransferFrom / KRC90.safeTransferFrom /
    // safeBatchTransferFrom would revert on any transfer INTO this wallet —
    // both contracts require the recipient (if it has code) to answer the
    // correct selector, and now actually check the returned value (see the
    // KRC30.sol/KRC90.sol fix applied alongside this contract).

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }
}


// =============================================================================
// Business/Bank/Cooperative/Merchant-POS wallet tier  (source: contracts/MultiSigWallet.sol)
// =============================================================================

/// @title MultiSigWallet
/// @notice The "institutional" wallet tier — used for Business, Bank, and
///         Parastatal accounts issued via `WalletFactory`. A single-owner
///         wallet is the wrong primitive for any of these: a business
///         shouldn't lose its treasury if one employee's key is
///         compromised, a bank needs more than one person's sign-off on
///         outgoing funds as a baseline control, and a parastatal answers
///         to a board, not an individual. This contract is what all three
///         actually need — an M-of-N signer quorum — with the specific
///         thresholds and limits customized per issuance (see
///         `WalletFactory`'s template system) rather than hardcoded here.
/// @dev Still fully non-custodial: neither `WalletFactory` nor its admin
///      hold any authority over funds after issuance. The admin can only
///      set POLICY FLOORS at the template level (minimum signer count,
///      minimum threshold ratio, maximum daily fast-path limit) at the
///      moment of issuance — it cannot add/remove signers, change the
///      threshold, move funds, or freeze this wallet after deployment.
///      Everything that touches funds or membership after that point is
///      gated by `onlySelf`, meaning it can only happen through this
///      wallet's own quorum-approved propose/confirm/execute flow — the
///      signer group governs itself.
contract MultiSigWallet {
    enum TxStatus {
        None,
        Pending,
        Executed,
        Cancelled
    }

    struct Transaction {
        address target;
        uint256 value;
        bytes data;
        uint256 confirmations;
        TxStatus status;
        uint256 proposedAt;
    }

    address[] public signers;
    mapping(address => bool) public isSigner;
    uint256 public threshold;

    /// @notice Lets ANY single signer execute a native-token transfer up to
    ///         this amount per rolling 24h window without full quorum —
    ///         operational/petty-cash spending that shouldn't need a board
    ///         vote every time. Set to 0 at issuance (e.g. for a Bank
    ///         template) to disable this entirely and require full quorum
    ///         for every outgoing transaction, full stop.
    uint256 public dailySpendLimit;
    uint256 public spentToday;
    uint256 public dayWindowStart;

    uint256 public txNonce;
    mapping(uint256 => Transaction) public transactions;
    mapping(uint256 => mapping(address => bool)) public confirmedBy;

    bool private _initialized;

    event Initialized(address[] signers, uint256 threshold, uint256 dailySpendLimit);
    event TransactionProposed(uint256 indexed txId, address indexed proposer, address target, uint256 value);
    event TransactionConfirmed(uint256 indexed txId, address indexed signer, uint256 confirmations);
    event ConfirmationRevoked(uint256 indexed txId, address indexed signer);
    event TransactionExecuted(uint256 indexed txId, bytes result);
    event TransactionCancelled(uint256 indexed txId);
    event FastPathSpend(address indexed signer, address indexed target, uint256 value);
    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);
    event ThresholdChanged(uint256 newThreshold);
    event DailyLimitChanged(uint256 newLimit);

    error AlreadyInitialized();
    error NotSigner();
    error NotSelf();
    error InvalidThreshold();
    error TxNotPending(uint256 txId);
    error AlreadyConfirmed(uint256 txId);
    error NotYetConfirmed(uint256 txId);
    error QuorumNotReached(uint256 have, uint256 need);
    error CallFailed(bytes returnData);
    error ExceedsDailyLimit(uint256 requested, uint256 remaining);
    error DuplicateSigner(address signer);
    error CannotDropBelowThreshold();
    error FastPathDisabled();
    error ZeroAddressSigner();

    modifier onlySigner() {
        if (!isSigner[msg.sender]) revert NotSigner();
        _;
    }

    /// @dev Restricts a function to calls originating from THIS contract's
    ///      own `executeTransaction` — i.e. it can only be reached via a
    ///      quorum-approved proposal targeting `address(this)`. This is the
    ///      whole non-custodial governance model in one modifier: there is
    ///      no admin key that can add a signer or change the threshold,
    ///      only the signer group acting through its own quorum.
    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    /// @notice One-time initializer, called by `WalletFactory` immediately
    ///         after this clone is deployed (see
    ///         `WalletFactory.issueInstitutionalWallet`).
    function init(address[] calldata _signers, uint256 _threshold, uint256 _dailySpendLimit) external {
        if (_initialized) revert AlreadyInitialized();
        if (_threshold == 0 || _threshold > _signers.length) revert InvalidThreshold();
        _initialized = true;

        for (uint256 i = 0; i < _signers.length; i++) {
            if (_signers[i] == address(0)) revert ZeroAddressSigner();
            if (isSigner[_signers[i]]) revert DuplicateSigner(_signers[i]);
            isSigner[_signers[i]] = true;
            signers.push(_signers[i]);
        }

        threshold = _threshold;
        dailySpendLimit = _dailySpendLimit;
        dayWindowStart = block.timestamp;

        emit Initialized(_signers, _threshold, _dailySpendLimit);
    }

    // ─────────────────────── propose / confirm / execute ───────────────────────

    /// @notice Proposes a call and immediately confirms it as the proposer's
    ///         own signature — the same pattern Gnosis Safe and similar
    ///         multisigs use, so a proposal never sits at zero confirmations.
    function proposeTransaction(address target, uint256 value, bytes calldata data) external onlySigner returns (uint256 txId) {
        txId = txNonce++;
        transactions[txId] = Transaction({
            target: target,
            value: value,
            data: data,
            confirmations: 0,
            status: TxStatus.Pending,
            proposedAt: block.timestamp
        });
        emit TransactionProposed(txId, msg.sender, target, value);
        _confirm(txId);
    }

    function confirmTransaction(uint256 txId) external onlySigner {
        if (transactions[txId].status != TxStatus.Pending) revert TxNotPending(txId);
        _confirm(txId);
    }

    function _confirm(uint256 txId) private {
        if (confirmedBy[txId][msg.sender]) revert AlreadyConfirmed(txId);
        confirmedBy[txId][msg.sender] = true;
        Transaction storage t = transactions[txId];
        t.confirmations++;
        emit TransactionConfirmed(txId, msg.sender, t.confirmations);
    }

    function revokeConfirmation(uint256 txId) external onlySigner {
        Transaction storage t = transactions[txId];
        if (t.status != TxStatus.Pending) revert TxNotPending(txId);
        if (!confirmedBy[txId][msg.sender]) revert NotYetConfirmed(txId);

        confirmedBy[txId][msg.sender] = false;
        t.confirmations--;
        emit ConfirmationRevoked(txId, msg.sender);
    }

    /// @notice Executes a proposal once it has reached quorum. Callable by
    ///         any signer, not just the proposer — deliberately, so
    ///         execution doesn't bottleneck on one person being available.
    function executeTransaction(uint256 txId) external onlySigner returns (bytes memory) {
        Transaction storage t = transactions[txId];
        if (t.status != TxStatus.Pending) revert TxNotPending(txId);
        if (t.confirmations < threshold) revert QuorumNotReached(t.confirmations, threshold);

        t.status = TxStatus.Executed;
        (bool ok, bytes memory result) = t.target.call{value: t.value}(t.data);
        if (!ok) revert CallFailed(result);

        emit TransactionExecuted(txId, result);
        return result;
    }

    function cancelTransaction(uint256 txId) external onlySigner {
        Transaction storage t = transactions[txId];
        if (t.status != TxStatus.Pending) revert TxNotPending(txId);
        t.status = TxStatus.Cancelled;
        emit TransactionCancelled(txId);
    }

    // ─────────────────────── fast path: single-signer spend ───────────────────────

    /// @notice Sends native token up to the remaining daily allowance,
    ///         confirmed by exactly one signer — no proposal/quorum needed.
    ///         Deliberately restricted to a PLAIN value transfer (no
    ///         calldata) — this is not a general-purpose single-signer
    ///         execute path. If it accepted arbitrary `data`, a single
    ///         signer could call a KRC20/KRC30/KRC90 contract with
    ///         `value=0` (trivially under any daily limit) and drain every
    ///         token the wallet holds via ordinary transfer calldata,
    ///         completely bypassing quorum. Gating only the native `value`
    ///         field means nothing if the call itself is unrestricted.
    ///         Reverts entirely if `dailySpendLimit` was set to 0 at
    ///         issuance (the Bank template's default posture).
    function fastPathSpend(address payable target, uint256 value) external onlySigner returns (bool) {
        if (dailySpendLimit == 0) revert FastPathDisabled();

        if (block.timestamp >= dayWindowStart + 1 days) {
            dayWindowStart = block.timestamp;
            spentToday = 0;
        }

        uint256 remaining = dailySpendLimit > spentToday ? dailySpendLimit - spentToday : 0;
        if (value > remaining) revert ExceedsDailyLimit(value, remaining);

        spentToday += value;
        (bool ok, ) = target.call{value: value}("");
        if (!ok) revert CallFailed("");

        emit FastPathSpend(msg.sender, target, value);
        return ok;
    }

    // ─────────────────────── self-governance ───────────────────────
    // Every function below is `onlySelf` — reachable ONLY through this
    // wallet's own executeTransaction, targeting address(this). There is
    // no admin override anywhere in this section.

    function addSigner(address newSigner) external onlySelf {
        if (newSigner == address(0)) revert ZeroAddressSigner();
        if (isSigner[newSigner]) revert DuplicateSigner(newSigner);
        isSigner[newSigner] = true;
        signers.push(newSigner);
        emit SignerAdded(newSigner);
    }

    function removeSigner(address signerToRemove) external onlySelf {
        if (!isSigner[signerToRemove]) revert NotSigner();
        if (signers.length <= threshold) revert CannotDropBelowThreshold();

        isSigner[signerToRemove] = false;
        uint256 len = signers.length;
        for (uint256 i = 0; i < len; i++) {
            if (signers[i] == signerToRemove) {
                signers[i] = signers[len - 1];
                signers.pop();
                break;
            }
        }
        emit SignerRemoved(signerToRemove);
    }

    function changeThreshold(uint256 newThreshold) external onlySelf {
        if (newThreshold == 0 || newThreshold > signers.length) revert InvalidThreshold();
        threshold = newThreshold;
        emit ThresholdChanged(newThreshold);
    }

    /// @notice The signer group can raise or lower its own daily fast-path
    ///         limit — including enabling it if the template originally
    ///         set it to 0, since this is self-governance, not a
    ///         template-enforced ceiling being bypassed (the template's
    ///         `maxDailyLimit` only constrains what WalletFactory will
    ///         accept AT ISSUANCE; after that, it's the signers' wallet).
    function changeDailyLimit(uint256 newLimit) external onlySelf {
        dailySpendLimit = newLimit;
        emit DailyLimitChanged(newLimit);
    }

    // ─────────────────────── views ───────────────────────

    function signerCount() external view returns (uint256) {
        return signers.length;
    }

    function allSigners() external view returns (address[] memory) {
        return signers;
    }

    function remainingDailyAllowance() external view returns (uint256) {
        if (block.timestamp >= dayWindowStart + 1 days) return dailySpendLimit;
        return dailySpendLimit > spentToday ? dailySpendLimit - spentToday : 0;
    }

    // ─────────────────────── receiver hooks ───────────────────────
    // Same reasoning as Wallet.sol: without these, KRC30/KRC90 transfers
    // INTO this wallet would revert.

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }

    receive() external payable {}
}


// =============================================================================
// Wallet issuance factory (5 templates auto-registered at construction; sign-in-method audit metadata)  (source: contracts/WalletFactory.sol)
// =============================================================================

/// @title WalletFactory
/// @notice Issues non-custodial smart wallets across four account types —
///         Individual, Business, Bank, and Parastatal — from admin-defined
///         templates. Every wallet this factory deploys is a minimal-proxy
///         (EIP-1167) clone of one of two implementations:
///           - Individual  -> Wallet.sol (single-owner)
///           - Business/Bank/Parastatal -> MultiSigWallet.sol (M-of-N,
///             self-governing after issuance)
///
/// @dev NON-CUSTODIAL BY DESIGN — read this before wiring up admin keys:
///      The admin role here can only do two things: register/deactivate
///      templates, and set POLICY FLOORS on those templates (minimum
///      signer count, minimum threshold-to-signer ratio, maximum daily
///      fast-path limit). The admin cannot:
///        - see or hold any wallet's private keys (there are none to hold —
///          every wallet is controlled by the address(es) its own owner/
///          signers provide at issuance)
///        - add/remove a signer on an already-issued wallet
///        - change a wallet's threshold or daily limit after issuance
///        - move funds out of any issued wallet
///      Every one of those requires touching the wallet's own owner
///      (Individual) or its own signer quorum (Business/Bank/Parastatal) — see the
///      `onlySelf`-gated functions in MultiSigWallet.sol. A template registry
///      controlling ISSUANCE POLICY is not the same thing as custody, and
///      this contract is built to keep that line real, not just claimed.
contract WalletFactory {
    enum WalletKind {
        Individual,
        Business,
        Bank,
        Parastatal,
        Cooperative
    }

    struct WalletTemplate {
        WalletKind kind;
        address implementation;
        uint256 minSigners; // ignored for Individual
        uint256 minThresholdBps; // out of 10_000; ignored for Individual
        uint256 maxDailyLimit; // cap on the fast-path limit choosable at issuance; ignored for Individual
        bool active;
    }

    /// @notice Records which sign-in method authenticated the user an
    ///         Individual wallet was issued for — AUDIT METADATA ONLY.
    ///         This has zero effect on custody or control: whoever holds
    ///         the private key behind `owner` controls the wallet,
    ///         completely independent of what this enum says. In
    ///         particular, this contract never sees, derives, or stores
    ///         any key material — `owner` must already be a real address
    ///         controlled by the user before this is ever called, produced
    ///         by a proper non-custodial embedded-wallet provider (e.g.
    ///         Particle Network's MPC-TSS, already integrated in Infinity
    ///         Stack's web app) that authenticates via phone/Google/email
    ///         and only THEN hands back an address it has generated
    ///         through real multi-party computation — never by hashing the
    ///         phone number or Google ID into a key, which would be
    ///         trivially guessable and is not something this contract (or
    ///         any correctly-designed wallet system) should ever do.
    enum SignInMethod {
        Unspecified,
        Phone,
        Google,
        Email,
        ExternalWallet
    }

    struct WalletRecord {
        WalletKind kind;
        bytes32 templateId;
        address creator;
        uint256 createdAt;
        SignInMethod signInMethod;
    }

    address public admin;

    mapping(bytes32 => WalletTemplate) public templates;
    mapping(address => WalletRecord) public walletInfo;
    address[] public allWallets;

    event TemplateRegistered(
        bytes32 indexed templateId,
        WalletKind kind,
        address implementation,
        uint256 minSigners,
        uint256 minThresholdBps,
        uint256 maxDailyLimit
    );
    event TemplateDeactivated(bytes32 indexed templateId);
    event WalletIssued(address indexed wallet, bytes32 indexed templateId, WalletKind kind, address indexed creator, SignInMethod signInMethod);

    error NotAdmin();
    error TemplateNotFound(bytes32 templateId);
    error TemplateInactive(bytes32 templateId);
    error WrongKindForMethod();
    error BelowMinimumSigners(uint256 provided, uint256 required);
    error ThresholdRatioTooLow(uint256 providedBps, uint256 requiredBps);
    error DailyLimitExceedsTemplateMax(uint256 provided, uint256 max);
    error WalletAlreadyDeployed(address predicted);
    error InvalidImplementation();
    error ZeroAddressOwner();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    /// @notice Deploying this contract immediately registers five default
    ///         templates — individual, business-standard, bank-tier1,
    ///         cooperative-standard, merchant-pos — using the Wallet/
    ///         MultiSigWallet implementations supplied here. This means a
    ///         Cooperative (or any other) account can be issued the moment
    ///         this contract exists, with no separate registerTemplate
    ///         transactions required first. Admin can still add more
    ///         templates or adjust these via `registerTemplate` later —
    ///         this just seeds sensible defaults instead of starting empty.
    constructor(address _admin, address walletImplementation, address multiSigImplementation) {
        admin = _admin;
        _registerDefaultTemplates(walletImplementation, multiSigImplementation);
    }

    function _registerDefaultTemplates(address walletImplementation, address multiSigImplementation) private {
        _seedTemplate(
            keccak256(bytes("individual")),
            WalletKind.Individual,
            walletImplementation,
            0,
            0,
            0
        );
        _seedTemplate(
            keccak256(bytes("business-standard")),
            WalletKind.Business,
            multiSigImplementation,
            2,
            5000, // >=50% threshold
            5000 ether
        );
        _seedTemplate(
            keccak256(bytes("bank-tier1")),
            WalletKind.Bank,
            multiSigImplementation,
            3,
            6666, // exact 2-of-3 qualifies (exact cross-multiplication check, no floor-division rounding)
            0 // fast-path disabled — full quorum always required
        );
        _seedTemplate(
            keccak256(bytes("cooperative-standard")),
            WalletKind.Cooperative,
            multiSigImplementation,
            3,
            5000, // simple majority of a coop board/committee
            2000 ether
        );
        _seedTemplate(
            keccak256(bytes("merchant-pos")),
            WalletKind.Business,
            multiSigImplementation,
            1, // a single POS key works from day one
            0, // with 1 signer, threshold must be exactly 1 anyway — no ratio floor needed
            10000 ether // generous: this IS the operational wallet for daily sales
        );
    }

    function _seedTemplate(
        bytes32 templateId,
        WalletKind kind,
        address implementation,
        uint256 minSigners,
        uint256 minThresholdBps,
        uint256 maxDailyLimit
    ) private {
        templates[templateId] = WalletTemplate({
            kind: kind,
            implementation: implementation,
            minSigners: minSigners,
            minThresholdBps: minThresholdBps,
            maxDailyLimit: maxDailyLimit,
            active: true
        });
        emit TemplateRegistered(templateId, kind, implementation, minSigners, minThresholdBps, maxDailyLimit);
    }

    // ─────────────────────── admin: template management ───────────────────────

    /// @notice Registers (or overwrites) an issuance template. `templateId`
    ///         is typically `keccak256("bank-tier1")` or similar — a stable
    ///         identifier the frontend and any off-chain systems reference
    ///         by name rather than magic policy numbers.
    function registerTemplate(
        bytes32 templateId,
        WalletKind kind,
        address implementation,
        uint256 minSigners,
        uint256 minThresholdBps,
        uint256 maxDailyLimit
    ) external onlyAdmin {
        if (implementation == address(0)) revert InvalidImplementation();
        templates[templateId] = WalletTemplate({
            kind: kind,
            implementation: implementation,
            minSigners: minSigners,
            minThresholdBps: minThresholdBps,
            maxDailyLimit: maxDailyLimit,
            active: true
        });
        emit TemplateRegistered(templateId, kind, implementation, minSigners, minThresholdBps, maxDailyLimit);
    }

    /// @notice Deactivates a template so no new wallets can be issued from
    ///         it. Does nothing to wallets already issued under it — this
    ///         only affects future issuance, never existing wallets or
    ///         their funds, consistent with the non-custodial guarantee above.
    function deactivateTemplate(bytes32 templateId) external onlyAdmin {
        templates[templateId].active = false;
        emit TemplateDeactivated(templateId);
    }

    // ─────────────────────── issuance: Individual ───────────────────────

    /// @notice Issues a single-owner wallet. `owner` doesn't have to be
    ///         `msg.sender` — lets a platform issue a wallet on behalf of a
    ///         user who then takes sole control of it (the platform never
    ///         retains any access; `owner` is set once, atomically, in the
    ///         same transaction as deployment).
    function issueIndividualWallet(bytes32 templateId, address owner, bytes32 salt) external returns (address wallet) {
        WalletTemplate storage tmpl = _requireActiveTemplate(templateId);
        if (tmpl.kind != WalletKind.Individual) revert WrongKindForMethod();
        if (owner == address(0)) revert ZeroAddressOwner();

        bytes32 derivationSalt = keccak256(abi.encodePacked(salt, owner));
        wallet = _deploy(tmpl.implementation, derivationSalt);

        (bool ok, ) = wallet.call(abi.encodeWithSignature("init(address)", owner));
        require(ok, "WalletFactory: wallet init failed");

        _recordIssuance(wallet, templateId, tmpl.kind, msg.sender, SignInMethod.Unspecified);
    }

    /// @notice Same as `issueIndividualWallet`, but records which sign-in
    ///         method authenticated the user this wallet belongs to — pass
    ///         `owner` = the address a real non-custodial embedded-wallet
    ///         provider (e.g. Particle Network) generated for that phone/
    ///         Google/email login. This function does not, and cannot,
    ///         verify that claim; it only records what the caller (your
    ///         backend, presumably right after Particle's auth flow
    ///         succeeds) asserts. The security guarantee that `owner` is
    ///         actually controlled by the right person comes entirely from
    ///         your auth provider's flow completing correctly BEFORE this
    ///         is called — not from anything this contract checks.
    function issueIndividualWalletWithSignInMethod(
        bytes32 templateId,
        address owner,
        SignInMethod signInMethod,
        bytes32 salt
    ) external returns (address wallet) {
        WalletTemplate storage tmpl = _requireActiveTemplate(templateId);
        if (tmpl.kind != WalletKind.Individual) revert WrongKindForMethod();
        if (owner == address(0)) revert ZeroAddressOwner();

        bytes32 derivationSalt = keccak256(abi.encodePacked(salt, owner));
        wallet = _deploy(tmpl.implementation, derivationSalt);

        (bool ok, ) = wallet.call(abi.encodeWithSignature("init(address)", owner));
        require(ok, "WalletFactory: wallet init failed");

        _recordIssuance(wallet, templateId, tmpl.kind, msg.sender, signInMethod);
    }

    // ─────────────────────── issuance: Business / Bank / Parastatal ───────────────────────

    /// @notice Issues a multi-signature wallet against a template's policy
    ///         floors. The caller supplies the ACTUAL signers, threshold,
    ///         and daily limit for this specific wallet — the template only
    ///         constrains what's acceptable (e.g. a Bank template might
    ///         require >= 3 signers and a >=67% threshold ratio with no
    ///         fast-path spending at all), it doesn't dictate exact values.
    function issueInstitutionalWallet(
        bytes32 templateId,
        address[] calldata signers,
        uint256 threshold,
        uint256 dailyLimit,
        bytes32 salt
    ) external returns (address wallet) {
        WalletTemplate storage tmpl = _requireActiveTemplate(templateId);
        if (tmpl.kind == WalletKind.Individual) revert WrongKindForMethod();

        if (signers.length == 0) revert BelowMinimumSigners(0, tmpl.minSigners);
        if (signers.length < tmpl.minSigners) revert BelowMinimumSigners(signers.length, tmpl.minSigners);

        // Exact ratio check via cross-multiplication — NOT
        // (threshold * 10_000) / signers.length compared against
        // minThresholdBps. That floor-divides and silently rounds the
        // ratio down, which previously made a true 2-of-3 quorum
        // (66.67%) register as 6666bps and fail a 6667bps minimum that
        // was specifically chosen to mean "2-of-3 or stronger." This
        // formulation has no rounding error at all.
        if (threshold * 10_000 < signers.length * tmpl.minThresholdBps) {
            revert ThresholdRatioTooLow((threshold * 10_000) / signers.length, tmpl.minThresholdBps);
        }

        if (dailyLimit > tmpl.maxDailyLimit) revert DailyLimitExceedsTemplateMax(dailyLimit, tmpl.maxDailyLimit);

        bytes32 derivationSalt = keccak256(abi.encodePacked(salt, signers, threshold));
        wallet = _deploy(tmpl.implementation, derivationSalt);

        (bool ok, ) = wallet.call(
            abi.encodeWithSignature("init(address[],uint256,uint256)", signers, threshold, dailyLimit)
        );
        require(ok, "WalletFactory: multisig init failed");

        _recordIssuance(wallet, templateId, tmpl.kind, msg.sender, SignInMethod.Unspecified);
    }

    // ─────────────────────── views ───────────────────────

    /// @notice Computes the deterministic address a given issuance would
    ///         produce, without deploying it — useful for showing a user
    ///         their wallet's address before they've funded the issuance
    ///         transaction (a counterfactual address, same idea as HD
    ///         wallet derivation).
    function computeIndividualWalletAddress(bytes32 templateId, address owner, bytes32 salt) external view returns (address) {
        WalletTemplate storage tmpl = _requireActiveTemplate(templateId);
        bytes32 derivationSalt = keccak256(abi.encodePacked(salt, owner));
        return _computeAddress(tmpl.implementation, derivationSalt);
    }

    function computeInstitutionalWalletAddress(
        bytes32 templateId,
        address[] calldata signers,
        uint256 threshold,
        bytes32 salt
    ) external view returns (address) {
        WalletTemplate storage tmpl = _requireActiveTemplate(templateId);
        bytes32 derivationSalt = keccak256(abi.encodePacked(salt, signers, threshold));
        return _computeAddress(tmpl.implementation, derivationSalt);
    }

    function allWalletsCount() external view returns (uint256) {
        return allWallets.length;
    }

    // ─────────────────────── internals ───────────────────────

    function _requireActiveTemplate(bytes32 templateId) private view returns (WalletTemplate storage tmpl) {
        tmpl = templates[templateId];
        if (tmpl.implementation == address(0)) revert TemplateNotFound(templateId);
        if (!tmpl.active) revert TemplateInactive(templateId);
    }

    function _recordIssuance(address wallet, bytes32 templateId, WalletKind kind, address creator, SignInMethod signInMethod) private {
        walletInfo[wallet] = WalletRecord({
            kind: kind,
            templateId: templateId,
            creator: creator,
            createdAt: block.timestamp,
            signInMethod: signInMethod
        });
        allWallets.push(wallet);
        emit WalletIssued(wallet, templateId, kind, creator, signInMethod);
    }

    function _deploy(address implementation, bytes32 derivationSalt) private returns (address wallet) {
        bytes memory bytecode = _cloneBytecode(implementation);
        assembly {
            wallet := create2(0, add(bytecode, 0x20), mload(bytecode), derivationSalt)
        }
        require(wallet != address(0), "WalletFactory: CREATE2 failed");
    }

    function _computeAddress(address implementation, bytes32 derivationSalt) private view returns (address predicted) {
        bytes memory bytecode = _cloneBytecode(implementation);
        predicted = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), derivationSalt, keccak256(bytecode)))))
        );
    }

    /// @dev Standard EIP-1167 minimal proxy bytecode pointing at
    ///      `implementation`. Generalized to take the implementation as a
    ///      parameter (rather than a single immutable) so one factory can
    ///      issue clones of either Wallet.sol or MultiSigWallet.sol
    ///      depending on the template.
    function _cloneBytecode(address implementation) private pure returns (bytes memory) {
        return abi.encodePacked(hex"3d602d80600a3d3981f3363d3d373d3d3d363d73", implementation, hex"5af43d82803e903d91602b57fd5bf3");
    }
}


// =============================================================================
// Merchant payments / subscriptions  (source: contracts/PaymentGateway.sol)
// =============================================================================

interface IKRC20Payable {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title PaymentGateway
/// @notice Merchant-facing payment rail on top of KRC20: one-off charges,
///         invoicing, and recurring subscriptions billed in a merchant-chosen
///         KRC20 token. Built for Infinity Stack's fiat on/off-ramp flow —
///         the off-chain ramp calls `chargeOneOff`/`processDueSubscriptions`
///         after converting a bank payment into on-chain tokens (or before
///         converting an on-chain payment back to fiat).
contract PaymentGateway {
    struct Merchant {
        address payoutAddress;
        uint256 platformFeeBps; // taken from each charge, sent to protocol treasury
        bool active;
    }

    struct Subscription {
        address subscriber;
        address merchant;
        address token;
        uint256 amount;
        uint256 interval; // seconds between charges
        uint256 nextChargeAt;
        bool active;
    }

    address public admin;
    address public treasury;
    uint256 public defaultPlatformFeeBps = 100; // 1%, applied to newly registered merchants

    mapping(address => Merchant) public merchants;
    mapping(bytes32 => Subscription) public subscriptions;
    uint256 private _subscriptionNonce;

    event MerchantRegistered(address indexed merchant, address payoutAddress, uint256 platformFeeBps);
    event MerchantUpdated(address indexed merchant, address payoutAddress, bool active);
    event MerchantFeeSet(address indexed merchant, uint256 platformFeeBps);
    event OneOffCharge(address indexed payer, address indexed merchant, address token, uint256 amount, uint256 platformFee);
    event SubscriptionCreated(bytes32 indexed subId, address indexed subscriber, address indexed merchant, uint256 amount, uint256 interval);
    event SubscriptionCharged(bytes32 indexed subId, uint256 amount, uint256 nextChargeAt);
    event SubscriptionCancelled(bytes32 indexed subId);

    error NotAdmin();
    error MerchantNotActive(address merchant);
    error NotSubscriber(bytes32 subId);
    error SubscriptionNotActive(bytes32 subId);
    error SubscriptionNotDue(bytes32 subId, uint256 nextChargeAt);
    error TransferFailed();
    error InvalidFeeBps(uint256 bps);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor(address _admin, address _treasury) {
        admin = _admin;
        treasury = _treasury;
    }

    // ─────────────────────────────── Merchant management ───────────────────────────────

    /// @notice Merchants self-register their payout address, but NOT their
    ///         own platform fee — that's admin-controlled (see `setMerchantFee`),
    ///         otherwise a merchant could simply declare a 0% fee and the
    ///         "platform fee" would be purely decorative.
    function registerMerchant(address payoutAddress) external {
        merchants[msg.sender] = Merchant({payoutAddress: payoutAddress, platformFeeBps: defaultPlatformFeeBps, active: true});
        emit MerchantRegistered(msg.sender, payoutAddress, defaultPlatformFeeBps);
    }

    /// @notice Merchants may update their own payout address and active
    ///         status, but not their fee.
    function updateMerchant(address payoutAddress, bool active) external {
        Merchant storage m = merchants[msg.sender];
        m.payoutAddress = payoutAddress;
        m.active = active;
        emit MerchantUpdated(msg.sender, payoutAddress, active);
    }

    /// @notice Admin-only: sets a specific merchant's platform fee.
    function setMerchantFee(address merchant, uint256 platformFeeBps) external onlyAdmin {
        if (platformFeeBps > 10_000) revert InvalidFeeBps(platformFeeBps);
        merchants[merchant].platformFeeBps = platformFeeBps;
        emit MerchantFeeSet(merchant, platformFeeBps);
    }

    function setDefaultPlatformFeeBps(uint256 bps) external onlyAdmin {
        if (bps > 10_000) revert InvalidFeeBps(bps);
        defaultPlatformFeeBps = bps;
    }

    // ─────────────────────────────────── One-off charges ───────────────────────────────────

    /// @notice Charges `amount` of `token` from the caller to `merchant`,
    ///         deducting the merchant's configured platform fee to treasury.
    function chargeOneOff(address merchant, address token, uint256 amount) external {
        Merchant storage m = merchants[merchant];
        if (!m.active) revert MerchantNotActive(merchant);

        uint256 platformFee = (amount * m.platformFeeBps) / 10_000;
        uint256 merchantAmount = amount - platformFee;

        bool ok1 = IKRC20Payable(token).transferFrom(msg.sender, m.payoutAddress, merchantAmount);
        if (!ok1) revert TransferFailed();

        if (platformFee > 0) {
            bool ok2 = IKRC20Payable(token).transferFrom(msg.sender, treasury, platformFee);
            if (!ok2) revert TransferFailed();
        }

        emit OneOffCharge(msg.sender, merchant, token, amount, platformFee);
    }

    // ─────────────────────────────────── Subscriptions ───────────────────────────────────

    /// @notice Creates a recurring subscription. Requires the subscriber to
    ///         have approved this contract for at least `amount` per billing
    ///         cycle on `token` (standard KRC20 allowance pattern).
    function createSubscription(address merchant, address token, uint256 amount, uint256 interval) external returns (bytes32 subId) {
        if (!merchants[merchant].active) revert MerchantNotActive(merchant);

        subId = keccak256(abi.encodePacked(msg.sender, merchant, token, amount, interval, _subscriptionNonce, block.timestamp));
        _subscriptionNonce++;

        subscriptions[subId] = Subscription({
            subscriber: msg.sender,
            merchant: merchant,
            token: token,
            amount: amount,
            interval: interval,
            nextChargeAt: block.timestamp, // first charge due immediately
            active: true
        });

        emit SubscriptionCreated(subId, msg.sender, merchant, amount, interval);
    }

    /// @notice Processes a due subscription charge. Callable by anyone (the
    ///         off-chain ramp, a keeper bot, or the merchant) — permissionless
    ///         so billing doesn't depend on a single operator staying online.
    function processSubscriptionCharge(bytes32 subId) external {
        Subscription storage sub = subscriptions[subId];
        if (!sub.active) revert SubscriptionNotActive(subId);
        if (block.timestamp < sub.nextChargeAt) revert SubscriptionNotDue(subId, sub.nextChargeAt);

        Merchant storage m = merchants[sub.merchant];
        if (!m.active) revert MerchantNotActive(sub.merchant);

        uint256 platformFee = (sub.amount * m.platformFeeBps) / 10_000;
        uint256 merchantAmount = sub.amount - platformFee;

        bool ok1 = IKRC20Payable(sub.token).transferFrom(sub.subscriber, m.payoutAddress, merchantAmount);
        if (!ok1) revert TransferFailed();
        if (platformFee > 0) {
            bool ok2 = IKRC20Payable(sub.token).transferFrom(sub.subscriber, treasury, platformFee);
            if (!ok2) revert TransferFailed();
        }

        sub.nextChargeAt = block.timestamp + sub.interval;
        emit SubscriptionCharged(subId, sub.amount, sub.nextChargeAt);
    }

    /// @notice Cancels a subscription. Callable by the subscriber or the merchant.
    function cancelSubscription(bytes32 subId) external {
        Subscription storage sub = subscriptions[subId];
        if (msg.sender != sub.subscriber && msg.sender != sub.merchant) revert NotSubscriber(subId);
        sub.active = false;
        emit SubscriptionCancelled(subId);
    }

    // ───────────────────────────────── Admin API ─────────────────────────────────

    function setTreasury(address newTreasury) external onlyAdmin {
        treasury = newTreasury;
    }
}


// =============================================================================
// Lock/mint bridge to Kifaru L1 (precompile-free)  (source: contracts/Bridge.sol)
// =============================================================================

// No HashingLib import: lockId/proofId only need collision-resistant
// binding, not the chain's hybrid keccak256+BLAKE3 identity scheme — that
// scheme matters where it IS the security property (PoWConsensus's mining
// puzzle); here it was an incidental dependency that made Bridge
// unusable on any chain without the BLAKE3 precompile, including a stock
// devnet with no custom go-ethereum fork at all. Plain keccak256 is
// exactly what virtually every production lock/mint bridge uses for this,
// with no loss of security.

interface IBridgeableToken {
    function mint(address to, uint256 amount) external;
    function burn(uint256 amount) external;
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

interface IValidatorQuorumCheck {
    function isActiveValidator(address account) external view returns (bool);
}

/// @title Bridge
/// @notice Lock/mint bridge between Kifaru and external chains.
///         Outbound: user locks a KRC20 on Kifaru, a validator quorum
///         attests to the lock, and the relayer (see /rust/relayer) mints
///         the wrapped equivalent on the destination chain.
///         Inbound: the relayer submits a validator-quorum-signed proof that
///         tokens were locked/burned on the external chain, and this
///         contract mints (or unlocks) the corresponding KRC20 here.
/// @dev Requires `quorumThreshold` distinct active-validator signatures
///      before releasing funds — no single relayer or validator can move
///      funds unilaterally.
contract Bridge {
    struct LockRecord {
        address token;
        address locker;
        uint256 amount;
        uint256 destinationChainId;
        bytes32 destinationAddress; // opaque — may be non-EVM
        uint256 lockedAt;
        bool released; // true once relayed/withdrawn back
    }

    address public admin;
    IValidatorQuorumCheck public validatorRegistry;
    uint256 public quorumThreshold;

    mapping(bytes32 => LockRecord) public locks; // keyed by lockId
    mapping(bytes32 => bool) public externalProofConsumed; // prevents replay of inbound mints

    /// @dev lockId/proofId => validator => signed off
    mapping(bytes32 => mapping(address => bool)) public attestations;
    mapping(bytes32 => uint256) public attestationCount;

    event Locked(bytes32 indexed lockId, address indexed token, address indexed locker, uint256 amount, uint256 destinationChainId, bytes32 destinationAddress);
    event Attested(bytes32 indexed id, address indexed validator, uint256 count);
    event Released(bytes32 indexed proofId, address indexed token, address indexed to, uint256 amount);
    event LockWithdrawn(bytes32 indexed lockId, address indexed locker, uint256 amount);

    error NotAdmin();
    error NotActiveValidator(address account);
    error AlreadyAttested(address validator);
    error QuorumNotReached(uint256 have, uint256 need);
    error ProofAlreadyConsumed(bytes32 proofId);
    error LockAlreadyReleased(bytes32 lockId);
    error LockNotFound(bytes32 lockId);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    modifier onlyActiveValidator() {
        if (!validatorRegistry.isActiveValidator(msg.sender)) revert NotActiveValidator(msg.sender);
        _;
    }

    constructor(address _admin, address _validatorRegistry, uint256 _quorumThreshold) {
        admin = _admin;
        validatorRegistry = IValidatorQuorumCheck(_validatorRegistry);
        quorumThreshold = _quorumThreshold;
    }

    // ─────────────────────────────── Outbound: lock ───────────────────────────────

    /// @notice Locks `amount` of `token` on Kifaru, earmarked for release
    ///         on `destinationChainId` to `destinationAddress`. Emits an event
    ///         the Rust relayer watches to begin the mint-side flow.
    function lock(address token, uint256 amount, uint256 destinationChainId, bytes32 destinationAddress) external returns (bytes32 lockId) {
        bool ok = IBridgeableToken(token).transferFrom(msg.sender, address(this), amount);
        require(ok, "Bridge: lock transferFrom failed");

        lockId = keccak256(
            abi.encodePacked(token, msg.sender, amount, destinationChainId, destinationAddress, block.timestamp, block.number)
        );

        locks[lockId] = LockRecord({
            token: token,
            locker: msg.sender,
            amount: amount,
            destinationChainId: destinationChainId,
            destinationAddress: destinationAddress,
            lockedAt: block.timestamp,
            released: false
        });

        emit Locked(lockId, token, msg.sender, amount, destinationChainId, destinationAddress);
    }

    // ─────────────────────────────── Inbound: attest + release ───────────────────────────────

    /// @notice A validator attests that `proofId` (see `deriveProofId`, which
    ///         binds it to the exact token/recipient/amount/source event —
    ///         NOT an arbitrary opaque value) has been observed and is valid.
    ///         Once `quorumThreshold` distinct validators attest, `release`
    ///         becomes callable for those exact parameters.
    function attest(bytes32 proofId) external onlyActiveValidator {
        if (attestations[proofId][msg.sender]) revert AlreadyAttested(msg.sender);
        attestations[proofId][msg.sender] = true;
        attestationCount[proofId] += 1;
        emit Attested(proofId, msg.sender, attestationCount[proofId]);
    }

    /// @notice Deterministically derives the proof ID that validators must
    ///         attest to for a given inbound release. Binding release's
    ///         parameters into the ID itself is what prevents someone from
    ///         taking a proofId that legitimately reached quorum for one
    ///         (token, to, amount) and replaying it with different values —
    ///         `release` recomputes this hash from its own arguments and
    ///         only proceeds if it matches an already-attested, in-quorum ID.
    function deriveProofId(
        address token,
        address to,
        uint256 amount,
        uint256 sourceChainId,
        bytes32 sourceEventId
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(token, to, amount, sourceChainId, sourceEventId));
    }

    /// @notice Mints/unlocks `amount` of `token` to `to` once the proof ID
    ///         derived from these exact parameters has reached quorum.
    ///         Single-use per derived ID.
    function release(
        address token,
        address to,
        uint256 amount,
        uint256 sourceChainId,
        bytes32 sourceEventId,
        bool mintNew
    ) external returns (bytes32 proofId) {
        proofId = deriveProofId(token, to, amount, sourceChainId, sourceEventId);

        if (externalProofConsumed[proofId]) revert ProofAlreadyConsumed(proofId);
        if (attestationCount[proofId] < quorumThreshold) {
            revert QuorumNotReached(attestationCount[proofId], quorumThreshold);
        }

        externalProofConsumed[proofId] = true;

        if (mintNew) {
            IBridgeableToken(token).mint(to, amount);
        } else {
            bool ok = IBridgeableToken(token).transferFrom(address(this), to, amount);
            require(ok, "Bridge: release transfer failed");
        }

        emit Released(proofId, token, to, amount);
    }

    /// @notice Lets a locker reclaim funds if the destination-side mint never
    ///         completes (e.g. relayer outage) — governed by admin sign-off
    ///         to prevent double-spend if the mint *did* happen but wasn't
    ///         observed yet.
    function withdrawUnreleasedLock(bytes32 lockId) external onlyAdmin {
        LockRecord storage record = locks[lockId];
        if (record.locker == address(0)) revert LockNotFound(lockId);
        if (record.released) revert LockAlreadyReleased(lockId);

        record.released = true;
        bool ok = IBridgeableToken(record.token).transferFrom(address(this), record.locker, record.amount);
        require(ok, "Bridge: withdrawal transfer failed");

        emit LockWithdrawn(lockId, record.locker, record.amount);
    }

    // ───────────────────────────────── Admin API ─────────────────────────────────

    function setQuorumThreshold(uint256 threshold) external onlyAdmin {
        quorumThreshold = threshold;
    }

    function setValidatorRegistry(address registry) external onlyAdmin {
        validatorRegistry = IValidatorQuorumCheck(registry);
    }
}


// =============================================================================
// Infinity Stack integration: escrow/handle-registry/KYC ledger  (source: l2-jumbopay/contracts/HandleRegistryEscrow.sol)
// =============================================================================

/// @title HandleRegistryEscrow
/// @notice Combined escrow / handle-registry / KYC contract, written to
///         match the uploaded Infinity Stack backend's exact contract
///         expectations (see its README's "Contract expectations" section
///         and src/config/blockchain.ts's CONTRACT_ABI) field-for-field,
///         so that backend runs against Jumbo Pay with ZERO code changes —
///         only new .env values (chainId 90220, this contract's deployed
///         address, an RPC URL pointed at Jumbo Pay).
/// @dev This is a relayer-custodial ledger, not a smart-contract wallet:
///      balances live in a mapping here, not in per-user contracts.
///      That's intentional — it matches Infinity Stack's actual model
///      (a single relayer wallet submits every transaction; the meta-tx
///      "WithSignature" functions let a non-custodial user authorize an
///      action without holding gas). This is a DIFFERENT non-custodial
///      model than WalletFactory/MultiSigWallet's (per-account smart
///      contract wallets) — both are deployed on Jumbo Pay side-by-side,
///      and an integrator picks whichever fits: a bank wanting Infinity
///      Stack's KES-pegged ledger uses this contract; an account wanting
///      its own on-chain multisig treasury uses WalletFactory instead.
///
///      Signature scheme matches backend/src/utils/signing.ts exactly:
///      messageHash = keccak256(abi.encodePacked(<fields>, deadline, address(this)))
///      then EIP-191-wrapped (toEthSignedMessageHash) before ecrecover.
///      Binding `address(this)` into the hash is what stops a signature
///      valid on one deployment from replaying on another.
contract HandleRegistryEscrow {
    address public admin;
    address public relayer;

    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public isKYC;
    mapping(bytes32 => address) private _handleToWallet;
    mapping(address => string) public handleOf;
    mapping(bytes32 => bool) public usedMessageHashes;

    struct Escrow {
        address from;
        address to;
        string toHandle;
        uint256 amount;
        bool claimed;
    }
    mapping(bytes32 => Escrow) public escrows;

    event HandleRegistered(address indexed wallet, string handle);
    event KYCUpdated(address indexed wallet, bool status);
    event EscrowCreated(bytes32 indexed escrowId, address indexed from, address indexed to, string toHandle, uint256 amount);
    event EscrowClaimed(bytes32 indexed escrowId, address indexed recipient);
    event Deposited(address indexed to, uint256 amount);
    event Withdrawn(address indexed from, uint256 amount);
    event RelayerChanged(address indexed newRelayer);

    error NotRelayer();
    error NotAdmin();
    error HandleAlreadyTaken(string handle);
    error HandleNotFound(string handle);
    error InsufficientBalance(uint256 available, uint256 required);
    error EscrowAlreadyClaimed(bytes32 escrowId);
    error EscrowNotFound(bytes32 escrowId);
    error InvalidSignature();
    error SignatureExpired(uint256 deadline, uint256 nowTs);
    error SignatureAlreadyUsed(bytes32 messageHash);
    error SenderNotKYC(address sender);
    error ZeroAddress();

    modifier onlyRelayer() {
        if (msg.sender != relayer) revert NotRelayer();
        _;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor(address _admin, address _relayer) {
        if (_admin == address(0) || _relayer == address(0)) revert ZeroAddress();
        admin = _admin;
        relayer = _relayer;
    }

    function setRelayer(address newRelayer) external onlyAdmin {
        if (newRelayer == address(0)) revert ZeroAddress();
        relayer = newRelayer;
        emit RelayerChanged(newRelayer);
    }

    // ─────────────────────────────── Handle registry ───────────────────────────────

    function registerHandle(address wallet, string calldata handle) external onlyRelayer {
        _registerHandle(wallet, handle);
    }

    /// @dev messageHash = keccak256(abi.encodePacked(wallet, handle, deadline, address(this)))
    ///      — matches buildRegisterHandleMessageHash in backend/src/utils/signing.ts exactly.
    function registerHandleWithSignature(
        address wallet,
        string calldata handle,
        uint256 deadline,
        bytes calldata signature
    ) external onlyRelayer {
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        bytes32 messageHash = keccak256(abi.encodePacked(wallet, handle, deadline, address(this)));
        _consumeSignature(messageHash, wallet, signature);
        _registerHandle(wallet, handle);
    }

    function _registerHandle(address wallet, string calldata handle) private {
        bytes32 key = keccak256(bytes(handle));
        if (_handleToWallet[key] != address(0)) revert HandleAlreadyTaken(handle);
        _handleToWallet[key] = wallet;
        handleOf[wallet] = handle;
        emit HandleRegistered(wallet, handle);
    }

    function resolveHandle(string calldata handle) external view returns (address) {
        address wallet = _handleToWallet[keccak256(bytes(handle))];
        if (wallet == address(0)) revert HandleNotFound(handle);
        return wallet;
    }

    // ─────────────────────────────────── KYC ───────────────────────────────────

    function setKYC(address wallet, bool status) external onlyRelayer {
        isKYC[wallet] = status;
        emit KYCUpdated(wallet, status);
    }

    // ───────────────────────── Balances (on-/off-ramp) ─────────────────────────

    /// @notice Credits `to`'s on-chain balance — called by the relayer from
    ///         the bank-deposit webhook path (KES on-ramp).
    function deposit(address to, uint256 amount) external onlyRelayer {
        balanceOf[to] += amount;
        emit Deposited(to, amount);
    }

    /// @notice Debits `from`'s balance for an off-ramp payout. The backend's
    ///         withdrawal saga calls this first, then attempts the payout,
    ///         and calls `deposit` again to reverse this if the payout fails.
    function withdraw(address from, uint256 amount) external onlyRelayer {
        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientBalance(bal, amount);
        balanceOf[from] = bal - amount;
        emit Withdrawn(from, amount);
    }

    // ───────────────────────────── Send / escrow / claim ─────────────────────────────

    function send(address from, string calldata toHandle, uint256 amount, bytes32 salt) external onlyRelayer returns (bytes32 escrowId) {
        return _send(from, toHandle, amount, salt);
    }

    /// @dev messageHash = keccak256(abi.encodePacked(from, toHandle, amount, salt, deadline, address(this)))
    ///      — matches buildSendMessageHash in backend/src/utils/signing.ts exactly.
    function sendWithSignature(
        address from,
        string calldata toHandle,
        uint256 amount,
        bytes32 salt,
        uint256 deadline,
        bytes calldata signature
    ) external onlyRelayer returns (bytes32 escrowId) {
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        bytes32 messageHash = keccak256(abi.encodePacked(from, toHandle, amount, salt, deadline, address(this)));
        _consumeSignature(messageHash, from, signature);
        return _send(from, toHandle, amount, salt);
    }

    function _send(address from, string calldata toHandle, uint256 amount, bytes32 salt) private returns (bytes32 escrowId) {
        if (!isKYC[from]) revert SenderNotKYC(from);

        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientBalance(bal, amount);

        address to = _handleToWallet[keccak256(bytes(toHandle))];
        if (to == address(0)) revert HandleNotFound(toHandle);

        balanceOf[from] = bal - amount;

        escrowId = keccak256(abi.encodePacked(from, to, toHandle, amount, salt, block.timestamp, block.number));
        escrows[escrowId] = Escrow({from: from, to: to, toHandle: toHandle, amount: amount, claimed: false});

        emit EscrowCreated(escrowId, from, to, toHandle, amount);
    }

    /// @notice Releases an escrow to its recipient. `signature` must be a
    ///         personal_sign over `escrowId`'s raw bytes directly (no
    ///         challenge round-trip — matches the backend README's claim
    ///         flow exactly) from the address the escrow was created for.
    function claimWithSignature(bytes32 escrowId, bytes calldata signature) external {
        Escrow storage e = escrows[escrowId];
        if (e.from == address(0)) revert EscrowNotFound(escrowId);
        if (e.claimed) revert EscrowAlreadyClaimed(escrowId);

        address recovered = _recoverSigner(_toEthSignedMessageHash(escrowId), signature);
        if (recovered != e.to) revert InvalidSignature();

        e.claimed = true;
        balanceOf[e.to] += e.amount;

        emit EscrowClaimed(escrowId, e.to);
    }

    // ───────────────────────────── Signature helpers ─────────────────────────────

    function _consumeSignature(bytes32 messageHash, address expectedSigner, bytes calldata signature) private {
        if (usedMessageHashes[messageHash]) revert SignatureAlreadyUsed(messageHash);
        address recovered = _recoverSigner(_toEthSignedMessageHash(messageHash), signature);
        if (recovered != expectedSigner) revert InvalidSignature();
        usedMessageHashes[messageHash] = true;
    }

    function _toEthSignedMessageHash(bytes32 hash) private pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
    }

    function _recoverSigner(bytes32 digest, bytes calldata signature) private pure returns (address) {
        if (signature.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert InvalidSignature();
        return recovered;
    }
}

