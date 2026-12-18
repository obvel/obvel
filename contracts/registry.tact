// TON Stealth Announcement Registry (Zero-TVL Contract)
//
// Security invariant:
// This contract NEVER custodies user funds. All USDT/TON payments go directly to
// the recipient's standard, audited TON WalletContractV5R1 (W5) stealth address.
// This contract ONLY emits lightweight on-chain announcements so recipients' WASM
// scanners can discover incoming stealth payments trustlessly.

import "@stdlib/deploy";

message(0x53544541) AnnounceStealth {
    schemeId: Int as uint8;           // 1 = Ed25519 + WalletContractV5R1
    viewTag: Int as uint8;            // First byte of domain-separated ECDH secret (256x scan speedup)
    ephemeralPubkey: Int as uint256;  // Compressed Ed25519 point R_eph = r * G
    stealthAddrHash: Int as uint256;  // Workchain-0 account hash of the target W5 stealth wallet
    metadata: Slice as remaining;     // Optional encrypted memo / invoice reference
}

message(0x53544542) StealthAnnouncementEvent {
    schemeId: Int as uint8;
    viewTag: Int as uint8;
    ephemeralPubkey: Int as uint256;
    stealthAddrHash: Int as uint256;
    timestamp: Int as uint32;
    metadata: Slice as remaining;
}

contract StealthAnnouncementRegistry with Deployable {
    totalAnnouncements: Int as uint64;

    init() {
        self.totalAnnouncements = 0;
    }

    // Any sender (or gasless relayer) can emit an announcement.
    // Metadata is bounded to <= 512 bits with 0 child refs to prevent cell-overflow DoS.
    // Excess TON attached to the message is refunded immediately to the sender.
    receive(msg: AnnounceStealth) {
        require(msg.schemeId == 1, "Unsupported stealth schemeId");
        require(msg.ephemeralPubkey != 0, "Invalid ephemeral pubkey");
        require(msg.metadata.bits() <= 512 && msg.metadata.refs() == 0, "Metadata exceeds 512-bit bound");

        self.totalAnnouncements += 1;

        emit(StealthAnnouncementEvent {
            schemeId: msg.schemeId,
            viewTag: msg.viewTag,
            ephemeralPubkey: msg.ephemeralPubkey,
            stealthAddrHash: msg.stealthAddrHash,
            timestamp: now(),
            metadata: msg.metadata
        }.toCell());

        // Refund all unused gas so this contract holds ZERO user TVL
        send(SendParameters {
            to: sender(),
            value: 0,
            mode: SendRemainingValue | SendIgnoreErrors,
            bounce: false
        });
    }

    get fun getTotalAnnouncements(): Int {
        return self.totalAnnouncements;
    }
}
