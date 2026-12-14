// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HashLockAccount
/// @notice A smart account that is owned by a random password instead of an ECDSA key.
///
/// Why: an EOA's secp256k1 public key is published the first time it signs a transaction.
/// Shor's algorithm on a large enough quantum computer turns that public key back into the
/// private key. This account never relies on an elliptic-curve signature. Ownership is the
/// knowledge of a preimage of a keccak256 hash, and the best known quantum attack on that is
/// Grover's algorithm, which still needs about 2^128 work for a 256-bit secret.
///
/// How:
///  - Off-chain, the owner picks one random 32-byte master password `P` and derives a one-time
///    secret per action: `secret_i = keccak256(abi.encodePacked(P, uint256(i)))`.
///    The account stores only `commitment = keccak256(abi.encode(secret_nonce))`.
///  - Phase 1, `commit`: post a sealed intent, the hash of (secret, call, next commitment).
///    It reveals nothing. Anyone may submit it (a throwaway gas wallet, a relayer, a bundler).
///  - Phase 2, `execute`: at least `minDelay` blocks later, reveal the secret and the call.
///    The account checks the password, checks that this exact intent was sealed earlier, runs
///    the call and rotates to the next commitment, so the revealed secret is spent.
///
/// A front-runner who reads the secret from the mempool cannot redirect the funds: their own
/// intent would have to be sealed `minDelay` blocks before they learned the secret. The
/// remaining risk is the honest reveal being held back for `minDelay` blocks, so send reveals
/// through a private relay with a fee that gets them into the next block.
///
/// This is a teaching contract: unaudited, no ERC-4337 entry point, no recovery.
contract HashLockAccount {
    /// keccak256(abi.encode(secret)) of the secret that authorises the next action.
    bytes32 public commitment;
    /// Number of executed actions. Also the index `i` of the next secret.
    uint256 public nonce;
    /// Blocks that must pass between sealing an intent and executing it.
    uint256 public immutable minDelay;
    /// Sealed intent => block number it was committed in.
    mapping(bytes32 => uint256) public committedAt;

    event Committed(bytes32 indexed intentHash, uint256 blockNumber);
    event Executed(uint256 indexed nonce, address indexed target, uint256 value, bytes32 nextCommitment);
    event Received(address indexed from, uint256 value);

    error WrongPassword();
    error NotCommitted();
    error TooEarly(uint256 readyAtBlock);
    error AlreadyCommitted();
    error EmptyCommitment();
    error CallFailed(bytes reason);

    constructor(bytes32 initialCommitment, uint256 minDelay_) payable {
        if (initialCommitment == bytes32(0)) revert EmptyCommitment();
        commitment = initialCommitment;
        minDelay = minDelay_ == 0 ? 1 : minDelay_;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    /// @notice Phase 1. Seal an intent without revealing the secret or the call.
    function commit(bytes32 intentHash) external {
        if (committedAt[intentHash] != 0) revert AlreadyCommitted();
        committedAt[intentHash] = block.number;
        emit Committed(intentHash, block.number);
    }

    /// @notice Phase 2. Reveal the one-time secret and run the sealed call.
    function execute(bytes32 secret, address target, uint256 value, bytes calldata data, bytes32 nextCommitment)
        external
        returns (bytes memory result)
    {
        if (commitmentOf(secret) != commitment) revert WrongPassword();
        if (nextCommitment == bytes32(0)) revert EmptyCommitment();

        bytes32 intentHash = sealIntent(nonce, secret, target, value, data, nextCommitment);
        uint256 at = committedAt[intentHash];
        if (at == 0) revert NotCommitted();
        if (block.number < at + minDelay) revert TooEarly(at + minDelay);

        // Effects before the call: the secret is spent even if the target re-enters.
        delete committedAt[intentHash];
        uint256 n = nonce;
        nonce = n + 1;
        commitment = nextCommitment;
        emit Executed(n, target, value, nextCommitment);

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) revert CallFailed(result);
    }

    /// @notice The commitment that a secret opens.
    function commitmentOf(bytes32 secret) public pure returns (bytes32) {
        return keccak256(abi.encode(secret));
    }

    /// @notice The sealed intent for an action. Compute it off-chain: calling this through a
    ///         public RPC would send the secret to that RPC.
    function sealIntent(
        uint256 nonce_,
        bytes32 secret,
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 nextCommitment
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(address(this), block.chainid, nonce_, secret, target, value, keccak256(data), nextCommitment)
        );
    }
}
