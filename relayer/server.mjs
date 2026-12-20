#!/usr/bin/env node
/**
 * Obvel Self-Hostable HTTP W5 Gasless Relayer (TONAPI-Compatible API).
 *
 * Exposes the exact TONAPI `/v2/gasless/*` endpoints so Obvel Mini App or any `@obvel/sdk` client
 * can withdraw TEP-74 Jettons from 0-TON Stealth W5 wallets without depending on third-party relayers:
 *   - GET  /health
 *   - GET  /v2/gasless/config
 *   - POST /v2/gasless/estimate/:master_id
 *   - POST /v2/gasless/send
 *
 * Security & Economics:
 *   - Client verifies every returned message with `@obvel/sdk/gasless-guard` BEFORE signing.
 *   - Relayer validates `w5_internal_signed_request` (0x73696e74) + Ed25519 signature against
 *     `wallet_public_key` before sponsoring TON gas on-chain.
 *   - Configurable flat commission (default 0.35 USDT = 350_000 micro-USDT; TON gas cost ~$0.15).
 *
 * Run standalone:
 *   PORT=8788 OBVEL_NETWORK=testnet RELAYER_SEED_HEX=<64-hex> node relayer/server.mjs
 */

import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireTon = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const {
  Address,
  Cell,
  SendMode,
  beginCell,
  external,
  internal,
  loadMessageRelaxed,
  storeMessage,
  toNano,
} = requireTon('@ton/core');
const { WalletContractV5R1 } = requireTon('@ton/ton');
const { keyPairFromSeed, signVerify } = requireTon('@ton/crypto');

export const W5_INTERNAL_SIGNED_OPCODE = 0x73696e74;
export const TEP74_TRANSFER_OPCODE = 0x0f8a7ea5;
export const USDT_MASTER_MAINNET_RAW =
  '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
export const USDT_MASTER_TESTNET_RAW =
  '0:f4bdd480fcd79d47dbaf6e037d1229115feb2e7ac0f119e160ebd5d031abdf2e';

function buildTep74TransferCell({ amount, destination, responseDestination }) {
  return beginCell()
    .storeUint(TEP74_TRANSFER_OPCODE, 32)
    .storeUint(0, 64)
    .storeCoins(amount)
    .storeAddress(destination)
    .storeAddress(responseDestination)
    .storeBit(false) // custom_payload = null
    .storeCoins(1n) // 1 nanoTON forward_ton_amount
    .storeBit(false) // forward_payload = empty
    .endCell();
}

/**
 * Parses a relaxed internal TEP-74 transfer BoC from a client's `/v2/gasless/estimate` request
 * and produces a TONAPI-compatible `SignRawParams` object (passing `@obvel/sdk/gasless-guard`).
 */
export function estimateGaslessRequest({
  masterId,
  body,
  relayAddress,
  supportedMasters,
  commissionMicro = 350_000n, // 0.35 USDT
  perTransferTonNano = 55_000_000n, // 0.055 TON per Jetton transfer
  ttlSec = 300,
}) {
  const normMaster = Address.parse(masterId).toRawString().toLowerCase();
  if (!supportedMasters.has(normMaster)) {
    throw new Error(`Unsupported gasless jetton master: ${masterId}`);
  }
  if (!body?.wallet_address || !Array.isArray(body.messages) || body.messages.length !== 1) {
    throw new Error('Expected wallet_address and exactly 1 relaxed TEP-74 message');
  }
  const fromWallet = Address.parse(body.wallet_address);
  const relaxedCell = Cell.fromHex(String(body.messages[0].boc ?? ''));
  const relaxedMsg = loadMessageRelaxed(relaxedCell.beginParse());
  if (relaxedMsg.info.type !== 'internal') {
    throw new Error('Only internal TEP-74 transfer messages are supported');
  }
  const jettonWalletAddr = relaxedMsg.info.dest;
  const s = relaxedMsg.body.beginParse();
  if (s.loadUint(32) !== TEP74_TRANSFER_OPCODE) {
    throw new Error('Message body must be a TEP-74 transfer (0x0f8a7ea5)');
  }
  s.loadUintBig(64); // query_id
  const userAmount = s.loadCoins();
  const userDest = s.loadAddress();
  if (userAmount <= 0n) throw new Error('Transfer amount must be > 0');

  const validUntil = Math.floor(Date.now() / 1000) + ttlSec;

  const userPayload = buildTep74TransferCell({
    amount: userAmount,
    destination: userDest,
    responseDestination: userDest,
  });
  const commissionPayload = buildTep74TransferCell({
    amount: commissionMicro,
    destination: relayAddress,
    responseDestination: relayAddress,
  });

  return {
    protocol_name: 'gasless',
    relay_address: relayAddress.toRawString(),
    commission: commissionMicro.toString(),
    from: fromWallet.toRawString(),
    valid_until: validUntil,
    messages: [
      {
        address: jettonWalletAddr.toRawString(),
        amount: perTransferTonNano.toString(),
        payload: userPayload.toBoc().toString('hex'),
      },
      {
        address: jettonWalletAddr.toRawString(),
        amount: perTransferTonNano.toString(),
        payload: commissionPayload.toBoc().toString('hex'),
      },
    ],
  };
}

/**
 * Verifies a client's signed `w5_internal_signed_request` (`0x73696e74`) cell and its
 * Ed25519 signature (stored in the last 512 bits of the W5 body cell) against `wallet_public_key`.
 */
export function verifySignedW5InternalRequest(walletPubkeyHex, signedBodyHex) {
  if (!/^[0-9a-fA-F]{64}$/.test(walletPubkeyHex)) {
    throw new Error('wallet_public_key must be 32 bytes hex');
  }
  const pubkey = Buffer.from(walletPubkeyHex, 'hex');
  const bodyCell = Cell.fromHex(signedBodyHex);
  const s = bodyCell.beginParse();

  if (s.remainingBits < 32 + 512) {
    throw new Error('Signed W5 internal body is too short');
  }
  const op = s.preloadUint(32);
  if (op !== W5_INTERNAL_SIGNED_OPCODE) {
    throw new Error(`Expected w5_internal_signed_request (0x73696e74), got 0x${op.toString(16)}`);
  }

  // W5 signed payload layout: signing_bits || signature(512 bits) with refs preserved on the signed cell
  const payloadBitLen = s.remainingBits - 512;
  const payloadBuilder = beginCell().storeBits(s.loadBits(payloadBitLen));
  while (s.remainingRefs > 0) {
    payloadBuilder.storeRef(s.loadRef());
  }
  const signature = s.loadBuffer(64);
  const signingHash = payloadBuilder.endCell().hash();

  if (!signVerify(signingHash, signature, pubkey)) {
    throw new Error('Invalid Ed25519 signature on w5_internal_signed_request');
  }

  return { pubkey, bodyCell, signingHash };
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(obj));
}

async function readJsonBody(req, maxBytes = 65536) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > maxBytes) throw new Error('Request body too large');
  }
  return raw ? JSON.parse(raw) : {};
}

export function createRelayerServer({
  isTestnet = true,
  relayAddress,
  supportedMasters,
  commissionMicro = 350_000n,
  sponsorTx,
}) {
  const masters =
    supportedMasters ??
    new Set([isTestnet ? USDT_MASTER_TESTNET_RAW : USDT_MASTER_MAINNET_RAW]);

  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/health') {
      sendJson(res, 200, {
        ok: true,
        network: isTestnet ? 'testnet' : 'mainnet',
        relayAddress: relayAddress.toString({ testOnly: isTestnet, bounceable: false }),
        commissionMicro: commissionMicro.toString(),
        supportedMasters: [...masters],
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/v2/gasless/config') {
      sendJson(res, 200, {
        relay_address: relayAddress.toRawString(),
        gas_jettons: [...masters].map((m) => ({ master_id: m })),
      });
      return;
    }

    if (req.method === 'POST' && url.pathname.startsWith('/v2/gasless/estimate/')) {
      try {
        const masterId = decodeURIComponent(url.pathname.slice('/v2/gasless/estimate/'.length));
        const body = await readJsonBody(req);
        const estimate = estimateGaslessRequest({
          masterId,
          body,
          relayAddress,
          supportedMasters: masters,
          commissionMicro,
        });
        sendJson(res, 200, estimate);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    if (req.method === 'POST' && url.pathname === '/v2/gasless/send') {
      try {
        const body = await readJsonBody(req);
        const { pubkey, bodyCell } = verifySignedW5InternalRequest(
          String(body.wallet_public_key ?? ''),
          String(body.boc ?? '')
        );
        const targetW5 = WalletContractV5R1.create({
          workchain: 0,
          publicKey: pubkey,
          walletId: { networkGlobalId: isTestnet ? -3 : -239 },
        });
        const txResult = await sponsorTx({ targetW5, bodyCell });
        sendJson(res, 200, { ok: true, ...txResult });
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });
}

// Standalone daemon entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const isTestnet = (process.env.OBVEL_NETWORK ?? 'testnet').toLowerCase() !== 'mainnet';
  const seedHex = process.env.RELAYER_SEED_HEX;
  if (!seedHex || !/^[0-9a-fA-F]{64}$/.test(seedHex)) {
    console.error('Set RELAYER_SEED_HEX (64 hex chars) to run the Obvel W5 Gasless Relayer.');
    process.exit(1);
  }
  const kp = keyPairFromSeed(Buffer.from(seedHex, 'hex'));
  const sponsorWallet = WalletContractV5R1.create({
    workchain: 0,
    publicKey: kp.publicKey,
    walletId: { networkGlobalId: isTestnet ? -3 : -239 },
  });
  const tonapiBase =
    process.env.TONAPI_URL ?? (isTestnet ? 'https://testnet.tonapi.io' : 'https://tonapi.io');
  const commissionMicro = BigInt(process.env.RELAYER_COMMISSION_MICRO ?? '350000');

  const sponsorTx = async ({ targetW5, bodyCell }) => {
    const sponsorAddr = sponsorWallet.address.toString({ testOnly: isTestnet, bounceable: false });
    const seqRes = await fetch(`${tonapiBase}/v2/wallet/${encodeURIComponent(sponsorAddr)}/seqno`);
    const seqno = seqRes.ok ? Number((await seqRes.json()).seqno ?? 0) : 0;

    const targetAcctRes = await fetch(
      `${tonapiBase}/v2/accounts/${encodeURIComponent(targetW5.address.toRawString())}`
    );
    const needsInit = !targetAcctRes.ok || (await targetAcctRes.json()).status !== 'active';

    const transfer = sponsorWallet.createTransfer({
      seqno,
      secretKey: kp.secretKey,
      sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
      messages: [
        internal({
          to: targetW5.address,
          value: toNano('0.14'),
          init: needsInit ? targetW5.init : undefined,
          bounce: false,
          body: bodyCell,
        }),
      ],
    });
    const boc = beginCell()
      .store(storeMessage(external({ to: sponsorWallet.address, body: transfer })))
      .endCell()
      .toBoc()
      .toString('base64');

    const broadcast = await fetch(`${tonapiBase}/v2/blockchain/message`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ boc }),
    });
    if (!broadcast.ok) {
      throw new Error(`Broadcast failed (${broadcast.status}): ${await broadcast.text()}`);
    }
    return { sponsoredWallet: targetW5.address.toString({ testOnly: isTestnet, bounceable: false }) };
  };

  const port = Number(process.env.PORT ?? '8788');
  const server = createRelayerServer({
    isTestnet,
    relayAddress: sponsorWallet.address,
    commissionMicro,
    sponsorTx,
  });
  server.listen(port, () => {
    console.log(
      `Obvel W5 Gasless Relayer (${isTestnet ? 'testnet' : 'mainnet'}) listening on http://127.0.0.1:${port}`
    );
    console.log(
      `  Sponsor wallet: ${sponsorWallet.address.toString({ testOnly: isTestnet, bounceable: false })}`
    );
  });
}
