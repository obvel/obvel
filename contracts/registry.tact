// TON Stealth Announcement Registry (Zero-User-TVL Contract)
//
// Security invariants:
// 1. Holds NO user funds — retains at most 0.01 TON rent reserve via `nativeReserve(ton("0.01"), ReserveAtMost)`
//    and refunds 100% of remaining balance to `sender()` via `SendRemainingBalance` (mode = 128).
// 2. Bounds inline `metadata` to <= 384 bits (48 bytes) with 0 child refs:
//    StealthAnnouncementEvent header is 32 + 8 + 8 + 256 + 256 + 32 = 592 bits;
//    592 + 384 = 976 <= 1023 bits (impossible to trigger TVM Cell Overflow exitCode 8).

import "@stdlib/deploy";

message(0x53544541) AnnounceStealth {
    schemeId: Int as uint8;           // 1 = Ed25519 + WalletContractV5R1
    viewTag: Int as uint8;            // First byte of domain-separated ECDH secret
    ephemeralPubkey: Int as uint256;  // Compressed Ed25519 point R_eph = r * G
    stealthAddrHash: Int as uint256;  // Workchain-0 account hash of the target W5 stealth wallet
    metadata: Slice as remaining;     // Optional encrypted memo (<= 384 bits, 0 refs)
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

    receive(msg: AnnounceStealth) {
        require(msg.schemeId == 1, "Unsupported stealth schemeId");
        require(msg.ephemeralPubkey != 0, "Invalid ephemeral pubkey");
        require(msg.metadata.bits() <= 384 && msg.metadata.refs() == 0, "Metadata exceeds 384-bit / 0-ref bound");

        self.totalAnnouncements += 1;

        emit(StealthAnnouncementEvent {
            schemeId: msg.schemeId,
            viewTag: msg.viewTag,
            ephemeralPubkey: msg.ephemeralPubkey,
            stealthAddrHash: msg.stealthAddrHash,
            timestamp: now(),
            metadata: msg.metadata
        }.toCell());

        // Retain at most 0.01 TON storage reserve; refund 100% of remaining balance to sender.
        nativeReserve(ton("0.01"), ReserveAtMost);
        send(SendParameters {
            to: sender(),
            value: 0,
            mode: SendRemainingBalance,
            bounce: false
        });
    }

    get fun getTotalAnnouncements(): Int {
        return self.totalAnnouncements;
    }
}
