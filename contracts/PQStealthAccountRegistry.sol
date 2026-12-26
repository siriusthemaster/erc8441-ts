// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title PQStealthAccountRegistry
/// @notice Reference contract registering ERC-8441 post-quantum stealth receive commitments
///         bound to EIP-7702 or EIP-8141 smart accounts.
/// @dev Strictly scoped to PQ stealth RECEIVE derivation readiness.
///      L1 spending remains transitional ECDSA until EIP-8141 PQ validation is live.
contract PQStealthAccountRegistry {
    uint256 public constant SCHEME_ERC8441_MLKEM768 = 8441;
    uint256 public constant SCHEME_ERC8441_HYBRID = 8442;

    uint8 public constant MODE_TRANSITIONAL_7702 = 0;
    uint8 public constant MODE_FUTURE_8141_PQ = 1;

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant REGISTER_TYPEHASH = keccak256(
        "RegisterCommitment(address owner,uint256 schemeId,bytes32 kemPubKeyHash,bytes32 viewKeyCommitment,uint8 spendAccountMode,uint256 nonce,uint256 deadline)"
    );
    uint256 private constant HALF_CURVE_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    struct Commitment {
        uint256 schemeId;
        bytes32 kemPubKeyHash;
        bytes32 viewKeyCommitment;
        uint8 spendAccountMode;
        uint64 updatedAt;
        bool active;
    }

    mapping(address owner => Commitment) public commitments;
    mapping(address owner => uint256) public nonces;

    event CommitmentRegistered(
        address indexed owner,
        uint256 indexed schemeId,
        bytes32 kemPubKeyHash,
        bytes32 viewKeyCommitment,
        uint8 spendAccountMode,
        uint256 nonce
    );
    event CommitmentRevoked(address indexed owner, uint256 nonce);

    error ZeroAddress();
    error InvalidScheme();
    error InvalidSpendMode();
    error ZeroCommitment();
    error Expired();
    error InvalidNonce();
    error InvalidSignature();
    error NotActive();

    constructor() {
        INITIAL_CHAIN_ID = block.chainid;
        INITIAL_DOMAIN_SEPARATOR = _computeDomainSeparator();
    }

    /// @notice Fork-safe EIP-712 domain separator.
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return block.chainid == INITIAL_CHAIN_ID ? INITIAL_DOMAIN_SEPARATOR : _computeDomainSeparator();
    }

    function _computeDomainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256("PQStealthAccountRegistry"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function registerDirect(
        uint256 schemeId,
        bytes32 kemPubKeyHash,
        bytes32 viewKeyCommitment,
        uint8 spendAccountMode
    ) external {
        _validateParams(schemeId, kemPubKeyHash, viewKeyCommitment, spendAccountMode);
        uint256 n = nonces[msg.sender]++;
        _store(msg.sender, schemeId, kemPubKeyHash, viewKeyCommitment, spendAccountMode, n);
    }

    function hashRegister(
        address owner,
        uint256 schemeId,
        bytes32 kemPubKeyHash,
        bytes32 viewKeyCommitment,
        uint8 spendAccountMode,
        uint256 nonce,
        uint256 deadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                REGISTER_TYPEHASH,
                owner,
                schemeId,
                kemPubKeyHash,
                viewKeyCommitment,
                spendAccountMode,
                nonce,
                deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }

    function registerBySig(
        address owner,
        uint256 schemeId,
        bytes32 kemPubKeyHash,
        bytes32 viewKeyCommitment,
        uint8 spendAccountMode,
        uint256 nonce,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (owner == address(0)) revert ZeroAddress();
        if (block.timestamp > deadline) revert Expired();
        _validateParams(schemeId, kemPubKeyHash, viewKeyCommitment, spendAccountMode);
        if (nonce != nonces[owner]) revert InvalidNonce();
        if (uint256(s) > HALF_CURVE_ORDER || (v != 27 && v != 28)) {
            revert InvalidSignature();
        }
        bytes32 digest =
            hashRegister(owner, schemeId, kemPubKeyHash, viewKeyCommitment, spendAccountMode, nonce, deadline);
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != owner) revert InvalidSignature();

        nonces[owner] = nonce + 1;
        _store(owner, schemeId, kemPubKeyHash, viewKeyCommitment, spendAccountMode, nonce);
    }

    function revoke() external {
        if (!commitments[msg.sender].active) revert NotActive();
        uint256 n = nonces[msg.sender]++;
        commitments[msg.sender].active = false;
        commitments[msg.sender].updatedAt = uint64(block.timestamp);
        emit CommitmentRevoked(msg.sender, n);
    }

    function _validateParams(
        uint256 schemeId,
        bytes32 kemPubKeyHash,
        bytes32 viewKeyCommitment,
        uint8 spendAccountMode
    ) internal pure {
        if (schemeId != SCHEME_ERC8441_MLKEM768 && schemeId != SCHEME_ERC8441_HYBRID) revert InvalidScheme();
        if (spendAccountMode > MODE_FUTURE_8141_PQ) revert InvalidSpendMode();
        if (kemPubKeyHash == bytes32(0) || viewKeyCommitment == bytes32(0)) revert ZeroCommitment();
    }

    function _store(
        address owner,
        uint256 schemeId,
        bytes32 kemPubKeyHash,
        bytes32 viewKeyCommitment,
        uint8 spendAccountMode,
        uint256 nonce
    ) internal {
        commitments[owner] = Commitment({
            schemeId: schemeId,
            kemPubKeyHash: kemPubKeyHash,
            viewKeyCommitment: viewKeyCommitment,
            spendAccountMode: spendAccountMode,
            updatedAt: uint64(block.timestamp),
            active: true
        });
        emit CommitmentRegistered(owner, schemeId, kemPubKeyHash, viewKeyCommitment, spendAccountMode, nonce);
    }
}
