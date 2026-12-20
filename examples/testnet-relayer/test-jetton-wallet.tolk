// Minimal TEP-74 Jetton Wallet in Tolk 1.5 for Obvel Testnet Gasless & Mode A Inline Stealth E2E.
// Supports standard TEP-74 opcodes:
//   - 0x0f8a7ea5 transfer
//   - 0x178d4519 internal_transfer
//   - 0x7362d09c transfer_notification (forwards Mode A inline stealth payload 0x53544549)
//   - 0xd53276db excesses
//   - get_wallet_data()

tolk 1.5.0

const ERR_NOT_OWNER = 705;
const ERR_INSUFFICIENT_BALANCE = 706;
const ERR_NOT_VALID_SENDER = 707;
const MIN_STORAGE_RESERVE = ton("0.005");

struct WalletStorage {
    balance: coins;
    ownerAddress: address;
    minterAddress: address;
    walletCode: cell;
}

fun WalletStorage.load() {
    return WalletStorage.fromCell(contract.getData());
}

fun WalletStorage.save(self) {
    contract.setData(self.toCell());
}

fun calcJettonWalletStateInit(owner: address, minter: address, walletCode: cell): ContractState {
    val emptyStorage: WalletStorage = {
        balance: 0,
        ownerAddress: owner,
        minterAddress: minter,
        walletCode: walletCode,
    };
    return {
        code: walletCode,
        data: emptyStorage.toCell(),
    };
}

struct (0x0f8a7ea5) JettonTransfer {
    queryId: uint64;
    amount: coins;
    destination: address;
    responseDestination: address?;
    customPayload: cell?;
    forwardTonAmount: coins;
    forwardPayload: RemainingBitsAndRefs;
}

struct (0x178d4519) JettonInternalTransfer {
    queryId: uint64;
    amount: coins;
    from: address;
    responseDestination: address?;
    forwardTonAmount: coins;
    forwardPayload: RemainingBitsAndRefs;
}

struct (0x7362d09c) JettonTransferNotification {
    queryId: uint64;
    amount: coins;
    sender: address;
    forwardPayload: RemainingBitsAndRefs;
}

struct (0xd53276db) JettonExcesses {
    queryId: uint64;
}

type IncomingMsg = JettonTransfer | JettonInternalTransfer;

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return;
    }

    val msg = lazy IncomingMsg.fromSlice(in.body);
    match (msg) {
        JettonTransfer => {
            var st = WalletStorage.load();
            assert (in.senderAddress == st.ownerAddress) throw ERR_NOT_OWNER;
            assert (st.balance >= msg.amount) throw ERR_INSUFFICIENT_BALANCE;

            st.balance -= msg.amount;
            st.save();

            val targetState = calcJettonWalletStateInit(msg.destination, st.minterAddress, st.walletCode);
            val deployAndTransfer = createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: { stateInit: targetState },
                body: JettonInternalTransfer {
                    queryId: msg.queryId,
                    amount: msg.amount,
                    from: st.ownerAddress,
                    responseDestination: msg.responseDestination,
                    forwardTonAmount: msg.forwardTonAmount,
                    forwardPayload: msg.forwardPayload,
                },
            });
            deployAndTransfer.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        JettonInternalTransfer => {
            var st = WalletStorage.load();
            if (in.senderAddress != st.minterAddress) {
                val expectedSenderState = calcJettonWalletStateInit(msg.from, st.minterAddress, st.walletCode);
                val expectedSenderAddr: address = AutoDeployAddress { stateInit: expectedSenderState }.buildAddress().endCell().beginParse() as address;
                assert (in.senderAddress == expectedSenderAddr) throw ERR_NOT_VALID_SENDER;
            }

            st.balance += msg.amount;
            st.save();

            if (msg.forwardTonAmount > 0) {
                val notify = createMessage({
                    bounce: BounceMode.NoBounce,
                    value: msg.forwardTonAmount,
                    dest: st.ownerAddress,
                    body: JettonTransferNotification {
                        queryId: msg.queryId,
                        amount: msg.amount,
                        sender: msg.from,
                        forwardPayload: msg.forwardPayload,
                    },
                });
                notify.send(SEND_MODE_PAY_FEES_SEPARATELY);
            }

            if (msg.responseDestination != null) {
                reserveToncoinsOnBalance(MIN_STORAGE_RESERVE, RESERVE_MODE_AT_MOST);
                val excess = createMessage({
                    bounce: BounceMode.NoBounce,
                    value: 0,
                    dest: msg.responseDestination!,
                    body: JettonExcesses { queryId: msg.queryId },
                });
                excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
            }
        }
    }
}

get fun get_wallet_data(): (int, address, address, cell) {
    val st = WalletStorage.load();
    return (st.balance, st.ownerAddress, st.minterAddress, st.walletCode);
}
