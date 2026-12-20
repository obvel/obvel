.PHONY: setup wasm test verify formal example build clean

setup:
	npm --prefix verify-ton ci
	npm --prefix miniapp ci

wasm:
	wasm-pack build crates/stealth-wasm --target nodejs --release --out-dir ../../verify-ton/wasm-pkg
	wasm-pack build crates/stealth-wasm --target web --release --out-dir ../../miniapp/src/wasm

test:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace

verify: test wasm
	node verify-ton/verify.mjs
	node verify-ton/tvm-sandbox.mjs
	node verify-ton/adversarial-security.mjs
	node contracts/test-registry.mjs
	node indexer/test-indexer.mjs
	node relayer/test-relayer.mjs
	node bot/test-bot.mjs
	node scripts/testnet-jetton-e2e.mjs --sandbox
	python3 test-vectors/generate_and_verify.py
	node examples/quickstart/index.mjs
	node eval/privacy-eval.mjs

formal:
	lean formal/lean/ObvelProtocol.lean
	cargo kani --package stealth-core

example:
	node examples/quickstart/index.mjs

build: wasm
	npm --prefix miniapp run build
