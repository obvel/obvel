.PHONY: test wasm verify vectors sdk privacy bench build all

test:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace

wasm:
	wasm-pack build crates/stealth-wasm --target nodejs --release --out-dir ../../verify-ton/wasm-pkg
	wasm-pack build crates/stealth-wasm --target web --release --out-dir ../../miniapp/src/wasm

verify: wasm
	cd verify-ton && node verify.mjs && node tvm-sandbox.mjs

vectors: wasm
	python3 test-vectors/generate_and_verify.py

sdk: wasm
	node sdk/typescript/examples/wallet-integration.mjs

privacy: wasm
	node eval/privacy-eval.mjs

bench: wasm
	node benchmarks/bench-wasm.mjs --label local

build: wasm
	cd miniapp && npm run build

all: test verify vectors sdk privacy build
