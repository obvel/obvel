// Obvel Stealth Announcement Registry — Tolk 1.5 Reference Implementation (Zero User TVL)
//
// Wire-format identical to `registry.tact`:
// - Accepts `AnnounceStealth` (opcode 0x53544541)
// - Emits `StealthAnnouncementEvent` ext_out_msg (opcode 0x53544542)
// - Bounds inline metadata to <= 384 bits and 0 refs (592 + 384 = 976 <= 1023 bits)
// - Retains at most 0.01 TON storage reserve (`RESERVE_MODE_AT_MOST`) and refunds 100% of excess TON.

tolk 1.5.0

const ERR_UNSUPPORTED_SCHEME = 1001;
const ERR_INVALID_EPHEMERAL_PUBKEY = 1002;
const ERR_METADATA_TOO_LARGE = 1003;
const ERR_UNKNOWN_OPCODE = 0xffff;

const MIN_RESERVE_TON = ton("0.01");

struct Storage {
    totalAnnouncements: uint64;
}

fun Storage.load() {
    return Storage.fromCell(contract.getData());
}

fun Storage.save(self) {
    contract.setData(self.toCell());
}

struct (0x53544541) AnnounceStealth {
    schemeId: uint8;
    viewTag: uint8;
    ephemeralPubkey: uint256;
    stealthAddrHash: uint256;
    metadata: RemainingBitsAndRefs;
}

struct (0x53544542) StealthAnnouncementEvent {
    schemeId: uint8;
    viewTag: uint8;
    ephemeralPubkey: uint256;
    stealthAddrHash: uint256;
    timestamp: uint32;
    metadata: RemainingBitsAndRefs;
}

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        reserveToncoinsOnBalance(MIN_RESERVE_TON, RESERVE_MODE_AT_MOST);
        val deployRefund = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
        });
        deployRefund.send(SEND_MODE_CARRY_ALL_BALANCE);
        return;
    }

    val msg = lazy AnnounceStealth.fromSlice(in.body, {
        throwIfOpcodeDoesNotMatch: ERR_UNKNOWN_OPCODE,
    });

    assert (msg.schemeId == 1) throw ERR_UNSUPPORTED_SCHEME;
    assert (msg.ephemeralPubkey != 0) throw ERR_INVALID_EPHEMERAL_PUBKEY;
    assert (
        msg.metadata.remainingBitsCount() <= 384 &&
        msg.metadata.remainingRefsCount() == 0
    ) throw ERR_METADATA_TOO_LARGE;

    var storage = lazy Storage.load();
    storage.totalAnnouncements += 1;
    storage.save();

    val emitMsg = createExternalLogMessage({
        dest: createAddressNone(),
        body: StealthAnnouncementEvent {
            schemeId: msg.schemeId,
            viewTag: msg.viewTag,
            ephemeralPubkey: msg.ephemeralPubkey,
            stealthAddrHash: msg.stealthAddrHash,
            timestamp: blockchain.now(),
            metadata: msg.metadata,
        },
    });
    emitMsg.send(SEND_MODE_REGULAR);

    reserveToncoinsOnBalance(MIN_RESERVE_TON, RESERVE_MODE_AT_MOST);
    val refund = createMessage({
        bounce: BounceMode.NoBounce,
        value: 0,
        dest: in.senderAddress,
    });
    refund.send(SEND_MODE_CARRY_ALL_BALANCE);
}

get fun getTotalAnnouncements(): uint64 {
    val storage = lazy Storage.load();
    return storage.totalAnnouncements;
}
