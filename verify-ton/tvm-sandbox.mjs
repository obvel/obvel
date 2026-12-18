import assert from 'node:assert/strict';
import { Blockchain } from '@ton/sandbox';
import { WalletContractV5R1, internal, toNano, SendMode, Address, external, storeMessage } from '@ton/ton';
import * as wasm from './wasm-pkg/stealth_wasm.js';

console.log('=== REAL TON TVM (@ton/sandbox) End-to-End Stealth W5 Execution Test ===\n');

const blockchain = await Blockchain.create();

// Actors on our local TVM blockchain
const senderTreasury = await blockchain.treasury('sender');
const relayerTreasury = await blockchain.treasury('gasless_relayer');
const finalDestination = await blockchain.treasury('final_destination');

// 1. Recipient generates Stealth Keypair in WASM (private keys stay in WASM/SecureStorage)
const kp = wasm.generate_keypair();
console.log('1. Recipient Stealth Meta-Address:', kp.meta_address);

// 2. Sender generates a fresh one-time Stealth Wallet V5R1 address in WASM
const payment = wasm.create_stealth_payment(kp.meta_address, false);
const stealthPubkey = Buffer.from(payment.stealth_pubkey_hex, 'hex');
const stealthWallet = blockchain.openContract(
  WalletContractV5R1.create({ workchain: 0, publicKey: stealthPubkey })
);

assert.equal(
  stealthWallet.address.toRawString(),
  payment.raw_address,
  'WASM W5 address must equal TVM WalletContractV5R1 address'
);
console.log('2. Derived Stealth W5 Address    :', payment.non_bounceable);

// 3. Sender funds the undeployed stealth W5 wallet with 10 TON on-chain in TVM
const fundRes = await senderTreasury.send({
  to: stealthWallet.address,
  value: toNano('10'),
  bounce: false, // non-bounceable for fresh undeployed stealth wallet!
});
assert.equal(fundRes.transactions.length >= 2, true, 'funding tx succeeded');
const initialStealthBal = (await blockchain.getContract(stealthWallet.address)).balance;
console.log(`3. Funded stealth wallet on TVM  : ${(Number(initialStealthBal) / 1e9).toFixed(4)} TON`);

// 4. Recipient scans announcement in WASM (watch-only)
const [match] = wasm.scan_announcements_batch(
  kp.meta_address,
  kp.view_scalar_hex,
  [
    {
      ephemeral_pubkey_hex: payment.ephemeral_pubkey_hex,
      view_tag: payment.view_tag,
      stealth_address_hash_hex: payment.raw_address.split(':')[1],
    },
  ],
  false
);
assert.ok(match, 'recipient must discover stealth payment');

// Custom signer backed by our WASM raw-scalar Ed25519 signer (no seed clamping!)
const wasmSigner = async (signingCell) => {
  const hashHex = signingCell.hash().toString('hex');
  const sigHex = wasm.sign_stealth_ton_hash(kp.spend_scalar_hex, match.tweak_hex, hashHex);
  return Buffer.from(sigHex, 'hex');
};

// =========================================================================
// TEST A: External Signed Deploy + Spend (verifying TVM CHKSIGNU on W5!)
// =========================================================================
const destBeforeA = (await blockchain.getContract(finalDestination.address)).balance;
const externalBody = await stealthWallet.createTransfer({
  seqno: 0,
  signer: wasmSigner,
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: finalDestination.address,
      value: toNano('3'),
      bounce: false,
      body: 'Stealth W5 external spend signed in WASM!',
    }),
  ],
});

const extMsg = external({
  to: stealthWallet.address,
  init: stealthWallet.init,
  body: externalBody,
});

const extRes = await blockchain.sendMessage(extMsg);
const stealthAddrBigInt = BigInt('0x' + stealthWallet.address.hash.toString('hex'));
const walletTxA = extRes.transactions.find((t) => t.address === stealthAddrBigInt);
assert.ok(walletTxA, 'stealth wallet must execute tx');
assert.equal(walletTxA.description.computePhase?.exitCode, 0, 'TVM CHKSIGNU + W5 external exitCode MUST be 0');

const destAfterA = (await blockchain.getContract(finalDestination.address)).balance;
const receivedA = destAfterA - destBeforeA;
assert.ok(receivedA > toNano('2.99'), 'destination must receive ~3 TON');
console.log(
  `4. [TEST A - External W5 Deploy+Spend] TVM exitCode=0! CHKSIGNU ACCEPTED WASM raw-scalar sig! Received: ${(Number(receivedA) / 1e9).toFixed(4)} TON`
);

// =========================================================================
// TEST B: Gasless Internal Signed Request via Relayer (W5 signed_internal!)
// =========================================================================
const destBeforeB = (await blockchain.getContract(finalDestination.address)).balance;
const seqnoAfterA = await stealthWallet.getSeqno();
assert.equal(seqnoAfterA, 1, 'seqno must increment to 1');

const gaslessInternalBody = await stealthWallet.createTransfer({
  seqno: seqnoAfterA,
  authType: 'internal',
  signer: wasmSigner,
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: finalDestination.address,
      value: toNano('4'),
      bounce: false,
      body: 'Stealth W5 GASLESS internal spend via Relayer!',
    }),
  ],
});

// Relayer injects the WASM-signed internal request into the stealth W5 wallet
const gaslessRes = await relayerTreasury.send({
  to: stealthWallet.address,
  value: toNano('0.05'), // relayer pays transit gas
  body: gaslessInternalBody,
});

const walletTxB = gaslessRes.transactions.find((t) => t.address === stealthAddrBigInt);
assert.ok(walletTxB, 'stealth wallet must execute gasless internal tx');
assert.equal(
  walletTxB.description.computePhase?.exitCode,
  0,
  'TVM CHKSIGNU + W5 gasless internal exitCode MUST be 0'
);

const destAfterB = (await blockchain.getContract(finalDestination.address)).balance;
const receivedB = destAfterB - destBeforeB;
assert.ok(receivedB > toNano('3.99'), 'destination must receive ~4 TON via gasless relayer');

const seqnoAfterB = await stealthWallet.getSeqno();
assert.equal(seqnoAfterB, 2, 'seqno must increment to 2');
console.log(
  `5. [TEST B - Gasless Internal W5 via Relayer] TVM exitCode=0! seqno=${seqnoAfterB}, Received: ${(Number(receivedB) / 1e9).toFixed(4)} TON`
);

// =========================================================================
// TEST C: Undeployed 0-TON Stealth W5 Gasless Deploy+Spend + Reinstall Recovery
// =========================================================================
// Simulates full client wipe -> 2-of-3 Shamir share recovery -> undeployed 0-TON W5 deploy via relayer!
const shares = wasm.split_recovery_shares(kp.spend_scalar_hex, kp.view_scalar_hex);
const recovered = wasm.combine_recovery_shares([shares[0], shares[2]]);
assert.equal(recovered.meta_address, kp.meta_address, 'Shamir recovery must restore exact meta-address');

const paymentC = wasm.create_stealth_payment(recovered.meta_address, false);
const stealthWalletC = blockchain.openContract(
  WalletContractV5R1.create({ workchain: 0, publicKey: Buffer.from(paymentC.stealth_pubkey_hex, 'hex') })
);
const [matchC] = wasm.scan_announcements_batch(
  recovered.meta_address,
  recovered.view_scalar_hex,
  [
    {
      ephemeral_pubkey_hex: paymentC.ephemeral_pubkey_hex,
      view_tag: paymentC.view_tag,
      stealth_address_hash_hex: paymentC.raw_address.split(':')[1],
    },
  ],
  false
);
assert.ok(matchC, 'recovered keypair must scan announcement');

const recoveredSigner = async (signingCell) => {
  const sigHex = wasm.sign_stealth_ton_hash(
    recovered.spend_scalar_hex,
    matchC.tweak_hex,
    signingCell.hash().toString('hex')
  );
  return Buffer.from(sigHex, 'hex');
};

const destBeforeC = (await blockchain.getContract(finalDestination.address)).balance;
const undeployedGaslessBody = await stealthWalletC.createTransfer({
  seqno: 0,
  authType: 'internal',
  signer: recoveredSigner,
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: finalDestination.address,
      value: toNano('0.05'),
      bounce: false,
      body: 'Undeployed 0-TON Stealth W5 Gasless Deploy + Spend after Shamir Recovery!',
    }),
  ],
});

// Relayer deploys the 0-TON undeployed stealth W5 AND triggers signed_internal in a single tx!
const deployGaslessRes = await relayerTreasury.send({
  to: stealthWalletC.address,
  value: toNano('0.12'), // relayer attaches transit gas (in production, reimbursed via Jetton action)
  init: stealthWalletC.init,
  body: undeployedGaslessBody,
});

const addrCBigInt = BigInt('0x' + stealthWalletC.address.hash.toString('hex'));
const walletTxC = deployGaslessRes.transactions.find((t) => t.address === addrCBigInt);
assert.ok(walletTxC, 'undeployed stealth wallet C must deploy and execute');
assert.equal(walletTxC.description.computePhase?.exitCode, 0, 'undeployed gasless deploy+spend exitCode MUST be 0');
const destAfterC = (await blockchain.getContract(finalDestination.address)).balance;
assert.ok(destAfterC - destBeforeC > toNano('0.049'), 'destination must receive transfer from 0-TON undeployed stealth W5');
assert.equal(await stealthWalletC.getSeqno(), 1, 'undeployed stealth W5 seqno must increment to 1');
console.log(
  `6. [TEST C - 0-TON Undeployed Stealth W5 Gasless Deploy+Spend after 2-of-3 Recovery] TVM exitCode=0! seqno=1`
);

console.log('\n🎉 REAL TVM SANDBOX VERIFICATION PASSED 100% (EXTERNAL, GASLESS, UNDEPLOYED 0-TON, & RECOVERY)!');
